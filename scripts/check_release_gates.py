#!/usr/bin/env python3
"""Deterministic release gate manifest builder and CI drift checker.

Tracks M1 (Gate 0), M4 (Gate 1), and Salesforce CRM Bridge states separately for:
- code readiness (in-repo implementation & CI wiring), and
- external evidence (independent third-party Gate 0 report, external paying
  customer in production, and live Salesforce sandbox validation).

Also validates `docs/STATUS.md` against:
- `packaging/core/scripts/verify_gate0_report.py` (single canonical Gate 0 verifier),
- `packaging/core/crates/arkhe-platform/src/lib.rs` (`bill` vs `bill_commercial`),
- `packaging/core/crates/arkhe-platform/src/billing.rs` (`BillingLedger::build_invoice`),
- `docs/mercado/design-partners.md` (discovery interviews, partner integrations, paying customers), and
- `config/release-gates.json` (committed deterministic gate manifest).

Guardrail: Never marks M1, M4, or Salesforce org validation closed using synthetic
fixtures, draft invoices, blank templates, or author self-audits.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

SCHEMA = "arkhe-release-gates/v1"

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from release_governance_contract import (  # noqa: E402
    AACA_EVIDENCE_SCHEMA_REL,
    AACA_REQUIRED_RUNTIME_MODULES,
    ARKHE_VERIFY_RELEASE_WORKFLOW_REL,
    CANONICAL_GATE0_VERIFIER_REL,
    CLOSED_SIGNOFF_STATUSES,
    CLOSEOUT_MD_REL,
    DEFAULT_ROOT,
    DESIGN_PARTNERS_REL,
    EVIDENCE_LEDGER_REL,
    EVIDENCE_VERIFIER_REL,
    FORBIDDEN_EXTERNAL_TOKENS,
    FRESHNESS_WATCHED_PATHS,
    GATE0_TEMPLATE_REL,
    GATE0_WORKFLOW_REL,
    MANIFEST_REL,
    ONPREM_ALERTS_REL,  # noqa: F401
    ONPREM_PROFILE_REL,
    ONPREM_REHEARSAL_SCRIPT_REL,  # noqa: F401
    ONPREM_REQUIRED_FILES,
    ONPREM_REQUIRED_SIGNOFF_COUNT,
    PHASE_B_RESULTS_REL,
    PLATFORM_BILLING_REL,
    PLATFORM_LIB_REL,
    RELEASE_TRAIN_WORKFLOW_REL,
    RELEASE_WORKFLOW_RELS,  # noqa: F401
    SALESFORCE_IMPLEMENTATION_REL,
    SALESFORCE_OPERATIONS_REL,
    SALESFORCE_ROOT_WORKFLOW_REL,
    SALESFORCE_VALIDATION_EVIDENCE_REL,
    STATUS_MD_REL,
    STATUS_SUMMARY_END,
    STATUS_SUMMARY_START,
    TRUSTED_BASE_MANIFEST_SCHEMA_REL,
    WINDOWS_ATTESTATION_EVIDENCE_REL,
    WINDOWS_MSI_WORKFLOW_REL,
    WINDOWS_RELEASE_WORKFLOW_REL,
)
from verify_federation_contract import loads_strict_json_object  # noqa: E402
from verify_release_evidence import HEX64_RE  # noqa: E402

STATUS_FINGERPRINT_RE = re.compile(r"release-status-fingerprint:\s*`?([0-9a-f]{16,64})`?")
ACTION_USES_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)", re.MULTILINE)
PINNED_SHA_RE = re.compile(r"@[0-9a-f]{40}\Z")
WINDOWS_REUSABLE_WORKFLOW_REL = ".github/workflows/reusable-windows-build-and-sign.yml"
SALESFORCE_PROMOTE_WORKFLOW_REL = ".github/workflows/salesforce-promote.yml"
REUSABLE_RELEASE_TRAIN_GATE_USES = "./.github/workflows/release-train-gate.yml"
RELEASE_TRAIN_GATE_JOB_ID = "release-train-gate"
RELEASE_TRAIN_ALLOWED_TIERS: tuple[str, ...] = ("technical_preview", "commercial_ga")
RELEASE_TRAIN_CALLER_CONTRACT: dict[str, dict[str, Any]] = {
    ARKHE_VERIFY_RELEASE_WORKFLOW_REL: {
        "gate_job": RELEASE_TRAIN_GATE_JOB_ID,
        "expected_tier": "technical_preview",
        "dependent_job": "publish-release",
        "require_production_condition": False,
    },
    WINDOWS_RELEASE_WORKFLOW_REL: {
        "gate_job": RELEASE_TRAIN_GATE_JOB_ID,
        "expected_tier": "commercial_ga",
        "dependent_job": "publish-release",
        "require_production_condition": False,
    },
    SALESFORCE_PROMOTE_WORKFLOW_REL: {
        "gate_job": RELEASE_TRAIN_GATE_JOB_ID,
        "expected_tier": "commercial_ga",
        "dependent_job": "promote",
        "require_production_condition": True,
    },
}
REUSABLE_RELEASE_PUBLISH_TOKEN = "reusable-release-publish.yml"
RELEASE_TRAIN_LEDGER_GATE_JOB = "evidence-ledger-gate"
REQUIRED_PUBLISH_PROMOTE_WORKFLOW_TIERS: dict[str, str] = {
    ARKHE_VERIFY_RELEASE_WORKFLOW_REL: "technical_preview",
    WINDOWS_RELEASE_WORKFLOW_REL: "commercial_ga",
    SALESFORCE_PROMOTE_WORKFLOW_REL: "commercial_ga",
}
PODMAN_CONTAINMENT_WORKFLOW_REL = ".github/workflows/podman-containment-verify.yml"
PODMAN_PREPARE_SCRIPT_REL = "scripts/prepare_unified_runner.py"
PODMAN_VERIFIER_SCRIPT_REL = "scripts/containment_verifier.py"
ACAL_EVIDENCE_SCHEMA_REL = "schemas/release-evidence/acal-epistemic-qualification.v1.schema.json"
ACAL_AGENT_LIB_REL = "cognition/arkhe-agent/src/lib.rs"
ACAL_EVAL_WORKER_REL = "cognition/arkhe-agent/src/bin/arkhe-eval-worker.rs"

SANDBOX_QUALIFICATION_SCHEMA = "arkhe-target-sandbox-qualification/v1"
SANDBOX_QUALIFICATION_ENVELOPE_KEY = "target_sandbox_qualification"
ALLOWED_SANDBOX_BACKENDS: tuple[str, ...] = ("landlock-lsm", "firecracker-microvm")
ALLOWED_FALLBACK_MODES: frozenset[str] = frozenset({"none", "disabled", "fail_closed"})
FORBIDDEN_PERMISSIVE_FALLBACK_FLAGS: tuple[str, ...] = (
    "permissive_fallback",
    "allow_permissive_fallback",
    "dev_fallback",
    "allow_dev_fallback",
    "fallback_to_unconfined",
    "sandbox_disabled",
)
MIN_LANDLOCK_ABI_VERSION = 4
ZERO_SHA256 = "0" * 64

REQUIRED_SANDBOX_QUALIFICATION_FIELDS: tuple[str, ...] = (
    "schema",
    "backend",
    "target_environment",
    "landlock_active",
    "firecracker_active",
    "permissive_fallback_allowed",
    "enforce_fail_closed",
    "barrier_qualification_sha256",
)

ERR_SANDBOX_QUALIFICATION_MISSING = "SANDBOX_QUALIFICATION_MISSING"
ERR_SANDBOX_QUALIFICATION_SCHEMA_INVALID = "SANDBOX_QUALIFICATION_SCHEMA_INVALID"
ERR_SANDBOX_PERMISSIVE_FALLBACK_FORBIDDEN = "SANDBOX_PERMISSIVE_FALLBACK_FORBIDDEN"
ERR_SANDBOX_FAIL_CLOSED_REQUIRED = "SANDBOX_FAIL_CLOSED_REQUIRED"
ERR_SANDBOX_TARGET_ENVIRONMENT_INVALID = "SANDBOX_TARGET_ENVIRONMENT_INVALID"
ERR_SANDBOX_BACKEND_INVALID = "SANDBOX_BACKEND_INVALID"
ERR_SANDBOX_ISOLATION_INACTIVE = "SANDBOX_ISOLATION_INACTIVE"
ERR_SANDBOX_LANDLOCK_ABI_UNSUPPORTED = "SANDBOX_LANDLOCK_ABI_UNSUPPORTED"
ERR_SANDBOX_FIRECRACKER_KVM_UNVERIFIED = "SANDBOX_FIRECRACKER_KVM_UNVERIFIED"
ERR_SANDBOX_BARRIER_DIGEST_INVALID = "SANDBOX_BARRIER_DIGEST_INVALID"
ERR_SANDBOX_SYNTHETIC_FORBIDDEN = "SANDBOX_SYNTHETIC_FORBIDDEN"


@dataclass(frozen=True)
class TargetSandboxQualification:
    """Contrato de qualificação do sandbox do ambiente alvo para portões de release.

    Exige comprovação explícita de isolamento por kernel Linux Landlock LSM (ABI >= 4)
    ou microVM Firecracker (KVM + jailer) em ambiente de produção, proibindo qualquer
    fallback permissivo.
    """

    schema: str
    backend: str
    target_environment: str
    landlock_active: bool
    firecracker_active: bool
    permissive_fallback_allowed: bool
    enforce_fail_closed: bool
    barrier_qualification_sha256: str
    landlock_abi_version: int | None = None
    kvm_verified: bool = False
    jailer_active: bool = False
    fallback_mode: str = "none"
    synthetic: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serializa o contrato de qualificação do sandbox para dicionário JSON."""
        return {
            "schema": self.schema,
            "backend": self.backend,
            "target_environment": self.target_environment,
            "landlock_active": self.landlock_active,
            "firecracker_active": self.firecracker_active,
            "permissive_fallback_allowed": self.permissive_fallback_allowed,
            "enforce_fail_closed": self.enforce_fail_closed,
            "barrier_qualification_sha256": self.barrier_qualification_sha256,
            "landlock_abi_version": self.landlock_abi_version,
            "kvm_verified": self.kvm_verified,
            "jailer_active": self.jailer_active,
            "fallback_mode": self.fallback_mode,
            "synthetic": self.synthetic,
        }


@dataclass(frozen=True)
class TargetSandboxQualificationResult:
    """Resultado determinístico e fail-closed da qualificação do sandbox alvo."""

    ok: bool
    qualification: TargetSandboxQualification | None
    error_codes: tuple[str, ...]
    errors: tuple[str, ...]


def _append_sandbox_error(
    error_codes: list[str], errors: list[str], code: str, message: str
) -> None:
    if code not in error_codes:
        error_codes.append(code)
    errors.append(f"[{code}] {message}")


def validate_target_sandbox_qualification(
    bundle: dict[str, Any],
) -> TargetSandboxQualificationResult:
    """Valida em modo fail-closed a qualificação de sandbox do ambiente alvo no envelope de release.

    Rejeita ausência de qualificação, qualquer fallback permissivo em produção,
    ausência de Landlock LSM (ABI >= 4) ou Firecracker microVM (KVM + jailer) ativos,
    digest de barreira inválido/zerado ou marcadores sintéticos.
    """
    error_codes: list[str] = []
    errors: list[str] = []

    if not isinstance(bundle, dict):
        _append_sandbox_error(
            error_codes,
            errors,
            ERR_SANDBOX_QUALIFICATION_MISSING,
            "Envelope de release inválido: esperado objeto JSON.",
        )
        return TargetSandboxQualificationResult(
            ok=False, qualification=None, error_codes=tuple(error_codes), errors=tuple(errors)
        )

    for flag in FORBIDDEN_PERMISSIVE_FALLBACK_FLAGS:
        if bundle.get(flag) is True or (
            isinstance(bundle.get(flag), str)
            and bundle[flag].strip().lower() not in ("", "false", "0", "none", "disabled")
        ):
            _append_sandbox_error(
                error_codes,
                errors,
                ERR_SANDBOX_PERMISSIVE_FALLBACK_FORBIDDEN,
                f"Flag permissiva proibida no envelope de release: {flag!r}={bundle[flag]!r}.",
            )

    raw = bundle.get(SANDBOX_QUALIFICATION_ENVELOPE_KEY)
    if not isinstance(raw, dict):
        _append_sandbox_error(
            error_codes,
            errors,
            ERR_SANDBOX_QUALIFICATION_MISSING,
            f"Campo obrigatório `{SANDBOX_QUALIFICATION_ENVELOPE_KEY}` ausente ou inválido no envelope de release.",
        )
        return TargetSandboxQualificationResult(
            ok=False, qualification=None, error_codes=tuple(error_codes), errors=tuple(errors)
        )

    for flag in FORBIDDEN_PERMISSIVE_FALLBACK_FLAGS:
        if raw.get(flag) is True or (
            isinstance(raw.get(flag), str)
            and raw[flag].strip().lower() not in ("", "false", "0", "none", "disabled")
        ):
            _append_sandbox_error(
                error_codes,
                errors,
                ERR_SANDBOX_PERMISSIVE_FALLBACK_FORBIDDEN,
                f"Flag permissiva proibida em `{SANDBOX_QUALIFICATION_ENVELOPE_KEY}`: {flag!r}={raw[flag]!r}.",
            )

    schema = raw.get("schema")
    if schema != SANDBOX_QUALIFICATION_SCHEMA:
        _append_sandbox_error(
            error_codes,
            errors,
            ERR_SANDBOX_QUALIFICATION_SCHEMA_INVALID,
            f"Schema de qualificação inválido: esperado {SANDBOX_QUALIFICATION_SCHEMA!r}, obtido {schema!r}.",
        )

    permissive_fallback_allowed = raw.get("permissive_fallback_allowed")
    if permissive_fallback_allowed is not False:
        _append_sandbox_error(
            error_codes,
            errors,
            ERR_SANDBOX_PERMISSIVE_FALLBACK_FORBIDDEN,
            "Fallback permissivo é proibido em produção (`permissive_fallback_allowed` deve ser `false`).",
        )

    fallback_mode = raw.get("fallback_mode", "none")
    if (
        not isinstance(fallback_mode, str)
        or fallback_mode.strip().lower() not in ALLOWED_FALLBACK_MODES
    ):
        _append_sandbox_error(
            error_codes,
            errors,
            ERR_SANDBOX_PERMISSIVE_FALLBACK_FORBIDDEN,
            f"`fallback_mode` inválido ou permissivo: {fallback_mode!r}.",
        )

    enforce_fail_closed = raw.get("enforce_fail_closed")
    if enforce_fail_closed is not True:
        _append_sandbox_error(
            error_codes,
            errors,
            ERR_SANDBOX_FAIL_CLOSED_REQUIRED,
            "O sandbox do ambiente alvo exige `enforce_fail_closed: true`.",
        )

    target_environment = raw.get("target_environment")
    if not isinstance(target_environment, str) or target_environment.strip() != "production":
        _append_sandbox_error(
            error_codes,
            errors,
            ERR_SANDBOX_TARGET_ENVIRONMENT_INVALID,
            f"`target_environment` deve ser 'production', obtido {target_environment!r}.",
        )

    backend = raw.get("backend")
    if not isinstance(backend, str) or backend not in ALLOWED_SANDBOX_BACKENDS:
        _append_sandbox_error(
            error_codes,
            errors,
            ERR_SANDBOX_BACKEND_INVALID,
            f"Backend de sandbox inválido: {backend!r} (permitidos: {ALLOWED_SANDBOX_BACKENDS}).",
        )

    landlock_active = raw.get("landlock_active")
    firecracker_active = raw.get("firecracker_active")
    landlock_abi_version = raw.get("landlock_abi_version")
    kvm_verified = raw.get("kvm_verified", False)
    jailer_active = raw.get("jailer_active", False)

    if backend == "landlock-lsm":
        if landlock_active is not True:
            _append_sandbox_error(
                error_codes,
                errors,
                ERR_SANDBOX_ISOLATION_INACTIVE,
                "Backend `landlock-lsm` exige `landlock_active: true`.",
            )
        if (
            not isinstance(landlock_abi_version, int)
            or isinstance(landlock_abi_version, bool)
            or landlock_abi_version < MIN_LANDLOCK_ABI_VERSION
        ):
            _append_sandbox_error(
                error_codes,
                errors,
                ERR_SANDBOX_LANDLOCK_ABI_UNSUPPORTED,
                f"Landlock LSM exige `landlock_abi_version >= {MIN_LANDLOCK_ABI_VERSION}`, obtido {landlock_abi_version!r}.",
            )
    elif backend == "firecracker-microvm":
        if firecracker_active is not True:
            _append_sandbox_error(
                error_codes,
                errors,
                ERR_SANDBOX_ISOLATION_INACTIVE,
                "Backend `firecracker-microvm` exige `firecracker_active: true`.",
            )
        if kvm_verified is not True or jailer_active is not True:
            _append_sandbox_error(
                error_codes,
                errors,
                ERR_SANDBOX_FIRECRACKER_KVM_UNVERIFIED,
                "Firecracker microVM exige `kvm_verified: true` e `jailer_active: true`.",
            )
    elif landlock_active is not True and firecracker_active is not True:
        _append_sandbox_error(
            error_codes,
            errors,
            ERR_SANDBOX_ISOLATION_INACTIVE,
            "Nenhum backend de isolamento (Landlock ou Firecracker) está ativo.",
        )

    barrier_digest = raw.get("barrier_qualification_sha256")
    if (
        not isinstance(barrier_digest, str)
        or not HEX64_RE.fullmatch(barrier_digest)
        or barrier_digest == ZERO_SHA256
    ):
        _append_sandbox_error(
            error_codes,
            errors,
            ERR_SANDBOX_BARRIER_DIGEST_INVALID,
            "`barrier_qualification_sha256` deve ser SHA-256 hexadecimal minúsculo válido e não zerado.",
        )

    synthetic = raw.get("synthetic", False)
    str_values = [str(v) for v in raw.values() if isinstance(v, str)]
    if synthetic is not False or _has_forbidden_external_token(str_values):
        _append_sandbox_error(
            error_codes,
            errors,
            ERR_SANDBOX_SYNTHETIC_FORBIDDEN,
            "Evidência sintética ou com tokens proibidos não pode qualificar sandbox de produção.",
        )

    if error_codes:
        return TargetSandboxQualificationResult(
            ok=False, qualification=None, error_codes=tuple(error_codes), errors=tuple(errors)
        )

    qualification = TargetSandboxQualification(
        schema=schema,
        backend=backend,
        target_environment=target_environment.strip(),
        landlock_active=bool(landlock_active),
        firecracker_active=bool(firecracker_active),
        permissive_fallback_allowed=False,
        enforce_fail_closed=True,
        barrier_qualification_sha256=barrier_digest,
        landlock_abi_version=landlock_abi_version if backend == "landlock-lsm" else None,
        kvm_verified=bool(kvm_verified),
        jailer_active=bool(jailer_active),
        fallback_mode=fallback_mode.strip().lower(),
        synthetic=False,
    )
    return TargetSandboxQualificationResult(
        ok=True, qualification=qualification, error_codes=(), errors=()
    )


def inspect_podman_sandbox_bundles(root: Path, raw_bundles: list[dict[str, Any]]) -> list[str]:
    """Filtra bundles de contenção aprovando somente os que possuem qualificação de sandbox alvo válida."""
    qualified_paths: list[str] = []
    for item in raw_bundles:
        rel_path = item.get("relative_path")
        raw_path = item.get("path")
        if not isinstance(rel_path, str) or not rel_path:
            continue
        bundle_path = Path(raw_path) if isinstance(raw_path, str) and raw_path else root / rel_path
        try:
            payload = loads_strict_json_object(
                bundle_path.read_text(encoding="utf-8"),
                context=str(bundle_path),
            )
        except Exception:
            continue
        if validate_target_sandbox_qualification(payload).ok:
            qualified_paths.append(rel_path)
    return qualified_paths


def _load_canonical_gate0_verifier(root: Path) -> Any:
    verifier_path = root / CANONICAL_GATE0_VERIFIER_REL
    spec = importlib.util.spec_from_file_location(
        "_arkhe_release_gates_verify_gate0", verifier_path
    )
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load canonical Gate 0 verifier: {verifier_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load_evidence_verifier() -> Any:
    verifier_path = Path(__file__).resolve().parent / "verify_release_evidence.py"
    spec = importlib.util.spec_from_file_location(
        "_arkhe_release_gates_verify_evidence", verifier_path
    )
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load release evidence verifier: {verifier_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _has_forbidden_external_token(cells: list[str]) -> bool:
    combined = " ".join(cells).lower()
    return any(tok in combined for tok in FORBIDDEN_EXTERNAL_TOKENS)


def _is_non_empty_cell(cell: str) -> bool:
    cleaned = re.sub(r"[`*_.\-\s]+", "", cell)
    return bool(cleaned)


def _extract_markdown_section(text: str, heading_prefix: str) -> str:
    lines = text.splitlines()
    start_idx: int | None = None
    for idx, line in enumerate(lines):
        if line.strip().startswith(heading_prefix):
            start_idx = idx + 1
            break
    if start_idx is None:
        return ""
    section_lines: list[str] = []
    for line in lines[start_idx:]:
        if line.strip().startswith("## "):
            break
        section_lines.append(line)
    return "\n".join(section_lines)


def _parse_markdown_table_rows(section_text: str) -> list[list[str]]:
    rows: list[list[str]] = []
    in_table = False
    for raw_line in section_text.splitlines():
        line = raw_line.strip()
        if line.startswith("|") and line.endswith("|"):
            cells = [c.strip() for c in line.strip("|").split("|")]
            if any(cells) and all(re.fullmatch(r":?-+:?", c) for c in cells if c):
                in_table = True
                continue
            if in_table:
                rows.append(cells)
        elif in_table:
            break
    return rows


def inspect_billing_code(root: Path) -> dict[str, bool]:
    lib_path = root / PLATFORM_LIB_REL
    billing_path = root / PLATFORM_BILLING_REL
    lib_text = lib_path.read_text(encoding="utf-8") if lib_path.is_file() else ""
    billing_text = billing_path.read_text(encoding="utf-8") if billing_path.is_file() else ""

    draft_match = re.search(
        r"pub\s+fn\s+bill\s*\(.*?status:\s*\"draft\".*?collects_payment:\s*false",
        lib_text,
        re.DOTALL,
    )
    commercial_match = re.search(
        r"pub\s+fn\s+bill_commercial\s*\(.*?status:\s*\"issued\".*?collects_payment:\s*true",
        lib_text,
        re.DOTALL,
    )
    ledger_match = re.search(
        r"pub\s+fn\s+build_invoice\s*\(.*?collects_payment:\s*true",
        billing_text,
        re.DOTALL,
    )
    return {
        "draft_billing_present": bool(draft_match),
        "commercial_billing_present": bool(commercial_match),
        "stripe_billing_ledger_present": bool(ledger_match),
    }


def inspect_design_partners(root: Path) -> dict[str, int]:
    partners_path = root / DESIGN_PARTNERS_REL
    if not partners_path.is_file():
        return {
            "discovery_interviews_count": 0,
            "partner_integrations_count": 0,
            "paying_customers_count": 0,
        }
    text = partners_path.read_text(encoding="utf-8")

    # Section 3: Dez entrevistas — columns: #, Data, Cargo, Organização, Episódio, Rodou..., Preço..., Seguimento
    sec3_rows = _parse_markdown_table_rows(_extract_markdown_section(text, "## 3."))
    interviews = 0
    for cells in sec3_rows:
        if len(cells) >= 5 and _is_non_empty_cell(cells[1]) and _is_non_empty_cell(cells[3]):
            if not _has_forbidden_external_token(cells[1:]):
                interviews += 1

    # Section 4: Fornecedores na integração — columns: #, Data, Organização, Superfície, Id do recibo, overall, Ambiente
    sec4_rows = _parse_markdown_table_rows(_extract_markdown_section(text, "## 4."))
    integrations = 0
    for cells in sec4_rows:
        if len(cells) >= 6 and all(_is_non_empty_cell(c) for c in cells[1:6]):
            if not _has_forbidden_external_token(cells[1:]):
                integrations += 1

    # Section 5: Gate 1 — columns: Data, Pagador, Referência do pagamento, Id do recibo em produção, overall, Quem mais viu
    sec5_rows = _parse_markdown_table_rows(_extract_markdown_section(text, "## 5."))
    paying_customers = 0
    for cells in sec5_rows:
        if len(cells) >= 5 and all(_is_non_empty_cell(c) for c in cells[:5]):
            overall = cells[4].strip("`*_ ").upper()
            if overall == "PASS" and not _has_forbidden_external_token(cells):
                paying_customers += 1

    return {
        "discovery_interviews_count": interviews,
        "partner_integrations_count": integrations,
        "paying_customers_count": paying_customers,
    }


def inspect_gate0_reports(root: Path) -> list[str]:
    evidence_dir = root / "docs" / "evidence"
    if not evidence_dir.is_dir():
        return []
    verifier = _load_canonical_gate0_verifier(root)
    results_md = root / PHASE_B_RESULTS_REL
    valid_reports: list[str] = []
    for report_path in sorted(evidence_dir.rglob("GATE0-REPORT-*.md")):
        if report_path.name == "GATE0-REPORT-TEMPLATE.md":
            continue
        res = verifier.validate_gate0_report(
            report_path,
            results_md_path=results_md if results_md.is_file() else None,
            require_sigstore=True,
        )
        if res.get("eligible_to_close_m1") is True:
            valid_reports.append(report_path.relative_to(root).as_posix())
    return valid_reports


def inspect_salesforce_bridge(root: Path) -> dict[str, Any]:
    code_ready = all(
        (root / rel).is_file()
        for rel in (
            SALESFORCE_ROOT_WORKFLOW_REL,
            "integrations/arkhe-crm-bridge/salesforce/package.json",
            "integrations/arkhe-crm-bridge/salesforce/scripts/check_metadata.py",
            "integrations/arkhe-crm-bridge/Cargo.toml",
        )
    )

    valid_evidence: list[str] = []
    validation_file = root / SALESFORCE_VALIDATION_EVIDENCE_REL
    if validation_file.is_file():
        try:
            payload = loads_strict_json_object(
                validation_file.read_text(encoding="utf-8"),
                context=str(validation_file),
            )
        except Exception:
            payload = {}
        if (
            isinstance(payload, dict)
            and payload.get("is_sandbox") is True
            and payload.get("salesforce_compilation_verified") is True
            and payload.get("passed") is True
            and payload.get("synthetic") is not True
        ):
            valid_evidence.append(SALESFORCE_VALIDATION_EVIDENCE_REL)

    return {
        "code_ready": code_ready,
        "org_compilation_verified": len(valid_evidence) > 0,
        "sandbox_validation_evidence": valid_evidence,
    }


def _is_valid_utc_timestamp(ts: str) -> bool:
    cleaned = ts.strip("`*_ ")
    if not cleaned:
        return False
    normalized = cleaned[:-1] + "+00:00" if cleaned.endswith("Z") else cleaned
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        return False
    return (
        dt.tzinfo is not None and dt.utcoffset() is not None and dt.utcoffset().total_seconds() == 0
    )


def _find_unpinned_uses(workflow_text: str) -> list[str]:
    unpinned: list[str] = []
    for raw_use in ACTION_USES_RE.findall(workflow_text):
        use = raw_use.strip().strip("'\"")
        if use.startswith("./") or use.startswith("docker://"):
            continue
        if not PINNED_SHA_RE.search(use):
            unpinned.append(use)
    return unpinned


def inspect_onprem_signoffs(root: Path) -> dict[str, Any]:
    files_present = all((root / rel).is_file() for rel in ONPREM_REQUIRED_FILES)
    profile_path = root / ONPREM_PROFILE_REL
    signoffs: list[dict[str, Any]] = []
    pending_signoffs: list[str] = []
    completed_count = 0

    if profile_path.is_file():
        text = profile_path.read_text(encoding="utf-8")
        sec6_rows = _parse_markdown_table_rows(_extract_markdown_section(text, "## 6."))
        for cells in sec6_rows:
            # Columns: Gate | Required Evidence | Status | Executed At (UTC) | Operator / Reviewer
            if len(cells) < 5 or not _is_non_empty_cell(cells[0]):
                continue
            gate_name = cells[0].strip()
            status_raw = cells[2].strip("`*_ ")
            executed_at = cells[3].strip("`*_ ")
            operator = cells[4].strip("`*_ ")
            is_closed = (
                status_raw.upper() in CLOSED_SIGNOFF_STATUSES
                and _is_valid_utc_timestamp(executed_at)
                and _is_non_empty_cell(operator)
                and not _has_forbidden_external_token(cells[2:])
            )
            if is_closed:
                completed_count += 1
            else:
                pending_signoffs.append(gate_name)
            signoffs.append(
                {
                    "gate": gate_name,
                    "status": "CLOSED" if is_closed else "OPEN",
                    "executed_at_utc": executed_at if is_closed else None,
                    "operator": operator if is_closed else None,
                }
            )

    required_count = ONPREM_REQUIRED_SIGNOFF_COUNT
    code_ready = files_present and len(signoffs) == required_count
    status = "CLOSED" if (required_count > 0 and completed_count >= required_count) else "OPEN"
    return {
        "source": f"{ONPREM_PROFILE_REL}#6-pre-onboarding-operational-sign-off-ledger",
        "code_ready": code_ready,
        "required_count": required_count,
        "completed_count": completed_count,
        "required_signoffs_count": required_count,
        "found_signoffs_count": len(signoffs),
        "completed_signoffs_count": completed_count,
        "pending_signoffs": pending_signoffs,
        "signoffs": signoffs,
        "status": status,
    }


def _workflow_actions_all_pinned(workflow_path: Path) -> bool:
    if not workflow_path.is_file():
        return False
    text = workflow_path.read_text(encoding="utf-8")
    uses = [u.strip().strip("'\"") for u in ACTION_USES_RE.findall(text)]
    external_uses = [u for u in uses if not u.startswith("./") and not u.startswith("docker://")]
    if not external_uses:
        return False
    return all(bool(PINNED_SHA_RE.search(u)) for u in external_uses)


def _read_windows_release_surface(root: Path) -> tuple[str, list[Path]]:
    """Return combined text and workflow paths for windows-release (including delegated reusable workflow)."""
    win_rel_path = root / WINDOWS_RELEASE_WORKFLOW_REL
    win_reusable_path = root / WINDOWS_REUSABLE_WORKFLOW_REL
    paths: list[Path] = []
    texts: list[str] = []
    if win_rel_path.is_file():
        paths.append(win_rel_path)
        rel_text = win_rel_path.read_text(encoding="utf-8")
        texts.append(rel_text)
        if "reusable-windows-build-and-sign.yml" in rel_text and win_reusable_path.is_file():
            paths.append(win_reusable_path)
            texts.append(win_reusable_path.read_text(encoding="utf-8"))
    return "\n".join(texts), paths


def _collect_workflow_texts(root: Path, workflow_path: Path) -> tuple[list[Path], str]:
    collected_paths: list[Path] = []
    texts: list[str] = []
    visited: set[Path] = set()
    queue: list[Path] = [workflow_path]
    while queue:
        current = queue.pop(0)
        resolved = current.resolve()
        if resolved in visited or not current.is_file():
            continue
        visited.add(resolved)
        text = current.read_text(encoding="utf-8")
        collected_paths.append(current)
        texts.append(text)
        for raw_use in ACTION_USES_RE.findall(text):
            use = raw_use.strip().strip("'\"")
            if use.startswith("./.github/workflows/"):
                rel = use[2:]
                queue.append(root / rel)
    return collected_paths, "\n".join(texts)


def inspect_windows_release_workflows(root: Path) -> dict[str, Any]:
    win_rel_path = root / WINDOWS_RELEASE_WORKFLOW_REL
    win_msi_path = root / WINDOWS_MSI_WORKFLOW_REL
    win_rel_paths, win_rel_text = _collect_workflow_texts(root, win_rel_path)
    win_msi_paths, win_msi_text = _collect_workflow_texts(root, win_msi_path)

    cosign_configured = (
        "sigstore/cosign-installer@" in win_rel_text
        and "cosign sign-blob" in win_rel_text
        and "SHA256SUMS.json" in win_rel_text
        and (
            "actions/attest@" in win_rel_text or "actions/attest-build-provenance@" in win_rel_text
        )
    )
    authenticode_present = "Get-AuthenticodeSignature" in win_rel_text
    msi_marked_unsigned = (
        "unsigned preview" in win_msi_text.lower()
        or "unsigned-preview" in win_msi_text.lower()
        or "unsigned ci verification" in win_msi_text.lower()
    )
    windows_pinned = (
        bool(win_rel_paths)
        and bool(win_msi_paths)
        and all(_workflow_actions_all_pinned(p) for p in win_rel_paths)
        and all(_workflow_actions_all_pinned(p) for p in win_msi_paths)
    )
    return {
        "windows_workflows_sha_pinned": windows_pinned,
        "cosign_oidc_attestation_configured": cosign_configured,
        "windows_msi_marked_unsigned_preview": msi_marked_unsigned,
        "all_actions_pinned": windows_pinned,
        "cosign_attestation_job_present": cosign_configured,
        "authenticode_verification_present": authenticode_present,
        "msi_ci_labeled_unsigned": msi_marked_unsigned,
        "verified_release_attestations": [],
    }


def inspect_windows_signed_release(root: Path) -> dict[str, Any]:
    win_wf = inspect_windows_release_workflows(root)
    release_wf = root / WINDOWS_RELEASE_WORKFLOW_REL
    msi_wf = root / WINDOWS_MSI_WORKFLOW_REL
    release_paths, release_text = _collect_workflow_texts(root, release_wf)
    msi_paths, msi_text = _collect_workflow_texts(root, msi_wf)

    authenticode_present = (
        "Get-AuthenticodeSignature" in release_text and "--require-signing" in release_text
    )
    msi_ci_labeled_unsigned = (
        win_wf["windows_msi_marked_unsigned_preview"] and "action-gh-release" not in msi_text
    )
    code_ready = (
        release_wf.is_file()
        and msi_wf.is_file()
        and win_wf["windows_workflows_sha_pinned"]
        and win_wf["cosign_oidc_attestation_configured"]
        and authenticode_present
        and msi_ci_labeled_unsigned
    )

    candidate_files: list[Path] = []
    primary_ev = root / WINDOWS_ATTESTATION_EVIDENCE_REL
    if primary_ev.is_file():
        candidate_files.append(primary_ev)
    evidence_dir = root / "docs" / "evidence"
    if evidence_dir.is_dir():
        candidate_files.extend(sorted(evidence_dir.rglob("windows-release-attestation*.json")))

    valid_attestations: list[str] = []
    for ev_path in candidate_files:
        try:
            payload = loads_strict_json_object(
                ev_path.read_text(encoding="utf-8"),
                context=str(ev_path),
            )
        except Exception:
            continue
        if not isinstance(payload, dict):
            continue
        release_tag = str(payload.get("release_tag", "")).strip()
        signer = str(payload.get("signer", "")).strip()
        if (
            payload.get("authenticode_verified") is True
            and payload.get("cosign_attestation_verified") is True
            and payload.get("synthetic") is not True
            and bool(release_tag)
            and bool(signer)
            and not _has_forbidden_external_token([release_tag, signer])
        ):
            rel = ev_path.relative_to(root).as_posix()
            if rel not in valid_attestations:
                valid_attestations.append(rel)

    return {
        "code_ready": code_ready,
        "windows_workflows_sha_pinned": win_wf["windows_workflows_sha_pinned"],
        "cosign_oidc_attestation_configured": win_wf["cosign_oidc_attestation_configured"],
        "windows_msi_marked_unsigned_preview": win_wf["windows_msi_marked_unsigned_preview"],
        "all_actions_pinned": win_wf["windows_workflows_sha_pinned"],
        "cosign_attestation_job_present": win_wf["cosign_oidc_attestation_configured"],
        "authenticode_verification_present": authenticode_present,
        "msi_ci_labeled_unsigned": msi_ci_labeled_unsigned,
        "verified_release_attestations": valid_attestations,
    }


def compute_release_surface_fingerprint(root: Path, manifest: dict[str, Any] | None = None) -> str:
    hasher = hashlib.sha256()
    for rel in FRESHNESS_WATCHED_PATHS:
        hasher.update(rel.encode("utf-8"))
        hasher.update(b"\n")
        if rel == MANIFEST_REL and manifest is not None:
            content = format_manifest_json(manifest)
        else:
            path = root / rel
            content = path.read_text(encoding="utf-8") if path.is_file() else ""
        normalized = content.replace("\r\n", "\n").replace("\r", "\n")
        hasher.update(normalized.encode("utf-8"))
        hasher.update(b"\0")
    return hasher.hexdigest()[:16]


def build_release_gate_manifest(root: Path = DEFAULT_ROOT) -> dict[str, Any]:
    ev_mod = _load_evidence_verifier()
    ledger_scan = ev_mod.scan_evidence_ledger(root / EVIDENCE_LEDGER_REL, root=root)
    valid_by_gate = ledger_scan["valid_by_gate"]

    m1_code_ready = all(
        (root / rel).is_file()
        for rel in (
            CANONICAL_GATE0_VERIFIER_REL,
            GATE0_TEMPLATE_REL,
            PHASE_B_RESULTS_REL,
            GATE0_WORKFLOW_REL,
        )
    )
    valid_gate0_reports = inspect_gate0_reports(root) if m1_code_ready else []
    m1_signed_bundles = [item["relative_path"] for item in valid_by_gate["M1"]]
    m1_ext_closed = len(valid_gate0_reports) > 0 or len(m1_signed_bundles) > 0

    billing = inspect_billing_code(root)
    m4_code_ready = (
        billing["draft_billing_present"]
        and billing["commercial_billing_present"]
        and billing["stripe_billing_ledger_present"]
    )
    partners = inspect_design_partners(root)
    m4_signed_bundles = [item["relative_path"] for item in valid_by_gate["M4"]]
    m4_ext_closed = partners["paying_customers_count"] > 0 or len(m4_signed_bundles) > 0

    sf = inspect_salesforce_bridge(root)
    sf_code_ready = sf["code_ready"]
    sf_signed_bundles = [item["relative_path"] for item in valid_by_gate["salesforce_crm_bridge"]]
    sf_ext_closed = sf["org_compilation_verified"] or len(sf_signed_bundles) > 0

    onprem = inspect_onprem_signoffs(root)
    onprem_code_ready = bool(onprem["code_ready"])
    onprem_signed_bundles = [
        item["relative_path"] for item in valid_by_gate.get("onprem_production_profile", [])
    ]
    onprem_staging_bundles = [
        item["relative_path"] for item in valid_by_gate.get("onprem_staging_rehearsal", [])
    ]
    onprem_ext_closed = (onprem["status"] == "CLOSED") or len(onprem_signed_bundles) > 0

    win = inspect_windows_signed_release(root)
    win_signed_bundles = [
        item["relative_path"] for item in valid_by_gate.get("windows_signed_release", [])
    ]
    win_all_attestations = list(
        dict.fromkeys(win["verified_release_attestations"] + win_signed_bundles)
    )
    win_code_ready = bool(win["code_ready"])
    win_ext_closed = len(win_all_attestations) > 0

    podman_code_ready = all(
        (root / rel).is_file()
        for rel in (
            PODMAN_PREPARE_SCRIPT_REL,
            PODMAN_VERIFIER_SCRIPT_REL,
            PODMAN_CONTAINMENT_WORKFLOW_REL,
        )
    )
    podman_signed_bundles = inspect_podman_sandbox_bundles(
        root, valid_by_gate.get("podman_runtime_containment", [])
    )
    podman_ext_closed = len(podman_signed_bundles) > 0

    acal_code_ready = all(
        (root / rel).is_file()
        for rel in (
            ACAL_EVIDENCE_SCHEMA_REL,
            ACAL_AGENT_LIB_REL,
            ACAL_EVAL_WORKER_REL,
            EVIDENCE_VERIFIER_REL,
        )
    )
    acal_signed_bundles = [
        item["relative_path"] for item in valid_by_gate.get("acal_epistemic_qualification", [])
    ]
    acal_ext_closed = len(acal_signed_bundles) > 0

    aaca_code_ready = all(
        (root / rel).is_file()
        for rel in (
            AACA_EVIDENCE_SCHEMA_REL,
            EVIDENCE_VERIFIER_REL,
            *AACA_REQUIRED_RUNTIME_MODULES,
        )
    )
    aaca_signed_bundles = [
        item["relative_path"] for item in valid_by_gate.get("aaca_algorithmic_competence", [])
    ]
    aaca_ext_closed = len(aaca_signed_bundles) > 0

    onprem_tier_summary = {
        "source": onprem["source"],
        "required_count": onprem["required_count"],
        "completed_count": onprem["completed_count"],
        "status": "CLOSED" if onprem_ext_closed else "OPEN",
    }
    tp_code_ready = (
        m1_code_ready
        and win["windows_workflows_sha_pinned"]
        and win["cosign_oidc_attestation_configured"]
        and win["windows_msi_marked_unsigned_preview"]
        and (root / ARKHE_VERIFY_RELEASE_WORKFLOW_REL).is_file()
    )
    tp_blocking = []
    if not tp_code_ready:
        tp_blocking.append("ci_and_signing_hardening")
    if not m1_ext_closed:
        tp_blocking.append("M1")
    if not win_ext_closed:
        tp_blocking.append("windows_signed_release")
    tp_eligible = tp_code_ready and m1_ext_closed and win_ext_closed

    ga_blocking = []
    if not tp_eligible:
        ga_blocking.append("technical_preview")
    if not (m4_code_ready and m4_ext_closed):
        ga_blocking.append("M4")
    if not (sf_code_ready and sf_ext_closed):
        ga_blocking.append("salesforce_crm_bridge")
    if not (win_code_ready and win_ext_closed):
        ga_blocking.append("windows_signed_release")
    if not (podman_code_ready and podman_ext_closed):
        ga_blocking.append("podman_runtime_containment")
    if not onprem_ext_closed:
        ga_blocking.append("onprem_production_signoffs")
    if not (acal_code_ready and acal_ext_closed):
        ga_blocking.append("acal_epistemic_qualification")
    if not (aaca_code_ready and aaca_ext_closed):
        ga_blocking.append("aaca_algorithmic_competence")
    ga_eligible = len(ga_blocking) == 0

    onprem_tier_summary = {
        "source": onprem["source"],
        "required_count": onprem["required_count"],
        "completed_count": onprem["completed_count"],
        "status": "CLOSED" if onprem_ext_closed else "OPEN",
    }

    return {
        "schema": SCHEMA,
        "authority": False,
        "canonical_gate0_verifier": CANONICAL_GATE0_VERIFIER_REL,
        "evidence_verifier": EVIDENCE_VERIFIER_REL,
        "evidence_ledger_dir": EVIDENCE_LEDGER_REL,
        "release_train_workflow": RELEASE_TRAIN_WORKFLOW_REL,
        "closeout_checklist": CLOSEOUT_MD_REL,
        "release_tier": {
            "technical_preview": {
                "name": "Technical Preview (Alpha)",
                "description": (
                    "Hardened signed and attested technical evaluation builds for external auditors "
                    "and design partners; never claims Commercial GA, M4 closure, or Salesforce org validation."
                ),
                "claims_production_readiness": False,
                "required_gates": [
                    "ci_gates_green",
                    "signed_and_attested_builds",
                    "M1",
                    "windows_signed_release",
                ],
                "code_readiness": {
                    "status": "READY" if tp_code_ready else "NOT_READY",
                    "gate0_workflow": GATE0_WORKFLOW_REL,
                    "release_workflows": [
                        ARKHE_VERIFY_RELEASE_WORKFLOW_REL,
                        WINDOWS_RELEASE_WORKFLOW_REL,
                    ],
                    "unsigned_preview_workflows": [
                        WINDOWS_MSI_WORKFLOW_REL,
                    ],
                    "windows_workflows_sha_pinned": win["windows_workflows_sha_pinned"],
                    "cosign_oidc_attestation_configured": win["cosign_oidc_attestation_configured"],
                    "windows_msi_marked_unsigned_preview": win[
                        "windows_msi_marked_unsigned_preview"
                    ],
                },
                "external_evidence": {
                    "status": "CLOSED" if (m1_ext_closed and win_ext_closed) else "OPEN",
                    "blocking_gates": tp_blocking,
                },
                "eligible": tp_eligible,
                "status": "READY" if tp_eligible else "OPEN",
            },
            "commercial_ga": {
                "name": "Commercial GA (Production)",
                "description": (
                    "Commercial production release requiring Technical Preview closure plus "
                    "M4 external paying customer, live Salesforce org validation, signed Windows release, "
                    "22-vector Podman runtime verification, all 6 on-prem operational sign-offs, "
                    "ACAL epistemic qualification (tau discipline & multi-seed ablation), "
                    "and AACA algorithmic competence (AlgorithmCard v1, A-G0..A-G8 & derived epistemic state)."
                ),
                "claims_production_readiness": True,
                "required_gates": [
                    "technical_preview",
                    "M4",
                    "salesforce_crm_bridge",
                    "windows_signed_release",
                    "podman_runtime_containment",
                    "onprem_production_signoffs",
                    "acal_epistemic_qualification",
                    "aaca_algorithmic_competence",
                ],
                "onprem_signoffs": onprem_tier_summary,
                "external_evidence": {
                    "status": "CLOSED" if ga_eligible else "OPEN",
                    "blocking_gates": ga_blocking,
                },
                "eligible": ga_eligible,
                "status": "READY" if ga_eligible else "OPEN",
            },
        },
        "gates": {
            "M1": {
                "name": "Gate 0 — Independent Third-Party Verification",
                "code_readiness": {
                    "status": "READY" if m1_code_ready else "NOT_READY",
                    "canonical_verifier": CANONICAL_GATE0_VERIFIER_REL,
                    "workflow": GATE0_WORKFLOW_REL,
                    "template": GATE0_TEMPLATE_REL,
                },
                "external_evidence": {
                    "status": "CLOSED" if m1_ext_closed else "OPEN",
                    "valid_third_party_reports": valid_gate0_reports,
                    "valid_third_party_report_count": len(valid_gate0_reports),
                    "signed_evidence_bundles": m1_signed_bundles,
                    "evidence_schema": "schemas/release-evidence/m1-third-party-audit.v1.schema.json",
                    "trusted_base_manifest_schema": TRUSTED_BASE_MANIFEST_SCHEMA_REL,
                    "checklist": f"{CLOSEOUT_MD_REL}#m1--gate-0-auditoria-independente-por-terceiro",
                },
                "overall_status": "CLOSED" if (m1_code_ready and m1_ext_closed) else "OPEN",
            },
            "M4": {
                "name": "Gate 1 — First External Paying Customer",
                "code_readiness": {
                    "status": "READY" if m4_code_ready else "NOT_READY",
                    "draft_billing_present": billing["draft_billing_present"],
                    "commercial_billing_present": billing["commercial_billing_present"],
                    "stripe_billing_ledger_present": billing["stripe_billing_ledger_present"],
                    "sources": [PLATFORM_LIB_REL, PLATFORM_BILLING_REL],
                },
                "external_evidence": {
                    "status": "CLOSED" if m4_ext_closed else "OPEN",
                    "discovery_interviews_count": partners["discovery_interviews_count"],
                    "partner_integrations_count": partners["partner_integrations_count"],
                    "paying_customers_count": partners["paying_customers_count"],
                    "signed_evidence_bundles": m4_signed_bundles,
                    "evidence_schema": "schemas/release-evidence/m4-commercial-payment.v1.schema.json",
                    "trusted_base_manifest_schema": TRUSTED_BASE_MANIFEST_SCHEMA_REL,
                    "evidence_source": DESIGN_PARTNERS_REL,
                    "checklist": f"{CLOSEOUT_MD_REL}#m4--gate-1-primeiro-cliente-pagante-externo",
                },
                "overall_status": "CLOSED" if (m4_code_ready and m4_ext_closed) else "OPEN",
            },
            "salesforce_crm_bridge": {
                "name": "Salesforce CRM Bridge — Org Validation & Governance",
                "code_readiness": {
                    "status": "READY" if sf_code_ready else "NOT_READY",
                    "root_workflow": SALESFORCE_ROOT_WORKFLOW_REL,
                    "operations_runbook": SALESFORCE_OPERATIONS_REL,
                },
                "external_evidence": {
                    "status": "CLOSED" if sf_ext_closed else "OPEN",
                    "org_compilation_verified": sf_ext_closed,
                    "sandbox_validation_evidence": sf["sandbox_validation_evidence"],
                    "signed_evidence_bundles": sf_signed_bundles,
                    "evidence_schema": "schemas/release-evidence/salesforce-sandbox-run.v1.schema.json",
                    "governance_blockers_ref": SALESFORCE_IMPLEMENTATION_REL,
                    "checklist": f"{CLOSEOUT_MD_REL}#salesforce-crm-bridge--validação-em-sandbox-e-governança",
                },
                "overall_status": "CLOSED" if (sf_code_ready and sf_ext_closed) else "OPEN",
            },
            "onprem_operational_signoffs": {
                "name": "On-Prem Production Profile — 6 Pre-Onboarding Operational Sign-Offs",
                "code_readiness": {
                    "status": "READY" if onprem_code_ready else "NOT_READY",
                    "profile_doc": ONPREM_PROFILE_REL,
                    "required_signoffs_count": onprem["required_signoffs_count"],
                    "found_signoffs_count": onprem["found_signoffs_count"],
                },
                "external_evidence": {
                    "status": "CLOSED" if onprem_ext_closed else "OPEN",
                    "completed_signoffs_count": onprem["completed_signoffs_count"],
                    "required_signoffs_count": onprem["required_signoffs_count"],
                    "pending_signoffs": onprem["pending_signoffs"],
                    "signoffs": onprem["signoffs"],
                    "signed_evidence_bundles": onprem_signed_bundles,
                    "staging_rehearsal_bundles": onprem_staging_bundles,
                    "evidence_source": ONPREM_PROFILE_REL,
                },
                "overall_status": "CLOSED" if (onprem_code_ready and onprem_ext_closed) else "OPEN",
            },
            "windows_signed_release": {
                "name": "Windows Signed Release — Authenticode & Cosign OIDC Attestation",
                "code_readiness": {
                    "status": "READY" if win_code_ready else "NOT_READY",
                    "release_workflow": WINDOWS_RELEASE_WORKFLOW_REL,
                    "msi_ci_workflow": WINDOWS_MSI_WORKFLOW_REL,
                    "all_actions_pinned": win["all_actions_pinned"],
                    "cosign_attestation_job_present": win["cosign_attestation_job_present"],
                    "authenticode_verification_present": win["authenticode_verification_present"],
                    "msi_ci_labeled_unsigned": win["msi_ci_labeled_unsigned"],
                },
                "external_evidence": {
                    "status": "CLOSED" if win_ext_closed else "OPEN",
                    "verified_release_attestations": win_all_attestations,
                    "verified_release_attestation_count": len(win_all_attestations),
                    "signed_evidence_bundles": win_signed_bundles,
                    "evidence_schema": "schemas/release-evidence/windows-signed-release.v1.schema.json",
                },
                "overall_status": "CLOSED" if (win_code_ready and win_ext_closed) else "OPEN",
            },
            "podman_runtime_containment": {
                "name": "Podman 22-Vector Runtime Containment — Rootless crun & Cosign OIDC",
                "code_readiness": {
                    "status": "READY" if podman_code_ready else "NOT_READY",
                    "workflow": PODMAN_CONTAINMENT_WORKFLOW_REL,
                    "prepare_script": PODMAN_PREPARE_SCRIPT_REL,
                    "verifier_script": PODMAN_VERIFIER_SCRIPT_REL,
                },
                "external_evidence": {
                    "status": "CLOSED" if podman_ext_closed else "OPEN",
                    "runtime_verified": podman_ext_closed,
                    "signed_evidence_bundles": podman_signed_bundles,
                    "evidence_schema": "schemas/release-evidence/podman-containment.v1.schema.json",
                },
                "overall_status": "CLOSED" if (podman_code_ready and podman_ext_closed) else "OPEN",
            },
            "acal_epistemic_qualification": {
                "name": "ACAL Epistemic Qualification — Tau Discipline & Multi-Seed Ablation",
                "code_readiness": {
                    "status": "READY" if acal_code_ready else "NOT_READY",
                    "evidence_schema": ACAL_EVIDENCE_SCHEMA_REL,
                    "evidence_verifier": EVIDENCE_VERIFIER_REL,
                    "eval_worker": ACAL_EVAL_WORKER_REL,
                    "agent_contract": ACAL_AGENT_LIB_REL,
                },
                "external_evidence": {
                    "status": "CLOSED" if acal_ext_closed else "OPEN",
                    "epistemic_qualified": acal_ext_closed,
                    "signed_evidence_bundles": acal_signed_bundles,
                    "evidence_schema": ACAL_EVIDENCE_SCHEMA_REL,
                    "checklist": f"{CLOSEOUT_MD_REL}#acal_epistemic_qualification--qualificação-epistêmica-acal-disciplina-τ-e-ablação",
                },
                "overall_status": "CLOSED" if (acal_code_ready and acal_ext_closed) else "OPEN",
            },
            "aaca_algorithmic_competence": {
                "name": "AACA Algorithmic Competence — AlgorithmCard v1, Gates A-G0..A-G8 & Derived Epistemic State",
                "code_readiness": {
                    "status": "READY" if aaca_code_ready else "NOT_READY",
                    "evidence_schema": AACA_EVIDENCE_SCHEMA_REL,
                    "evidence_verifier": EVIDENCE_VERIFIER_REL,
                    "runtime_modules": list(AACA_REQUIRED_RUNTIME_MODULES),
                },
                "external_evidence": {
                    "status": "CLOSED" if aaca_ext_closed else "OPEN",
                    "competence_verified": aaca_ext_closed,
                    "signed_evidence_bundles": aaca_signed_bundles,
                    "evidence_schema": AACA_EVIDENCE_SCHEMA_REL,
                    "trusted_base_manifest_schema": TRUSTED_BASE_MANIFEST_SCHEMA_REL,
                    "checklist": f"{CLOSEOUT_MD_REL}#aaca_algorithmic_competence",
                },
                "overall_status": "CLOSED" if (aaca_code_ready and aaca_ext_closed) else "OPEN",
            },
        },
    }


def render_status_summary_block(manifest: dict[str, Any]) -> str:
    gates = manifest["gates"]
    m1 = gates["M1"]
    m4 = gates["M4"]
    sf = gates["salesforce_crm_bridge"]
    onprem = gates["onprem_operational_signoffs"]
    win = gates["windows_signed_release"]
    podman = gates["podman_runtime_containment"]
    acal = gates["acal_epistemic_qualification"]
    aaca = gates["aaca_algorithmic_competence"]

    lines = [
        STATUS_SUMMARY_START,
        "## Resumo Automático de Portões de Release (`config/release-gates.json`)",
        "",
        "> Bloco gerado automaticamente por `python3 scripts/check_release_gates.py --sync-status`. Não editar manualmente.",
        "",
        "| Portão | Prontidão de Código | Evidência Externa | Status Geral | Resumo de Evidências |",
        "|---|---|---|---|---|",
        (
            f"| `M1` — Gate 0 (Auditoria Independente) | `{m1['code_readiness']['status']}` "
            f"| `{m1['external_evidence']['status']}` | `{m1['overall_status']}` "
            f"| `{m1['external_evidence']['valid_third_party_report_count']}` relatórios válidos de terceiro independente "
            f"(`{len(m1['external_evidence']['signed_evidence_bundles'])}` pacotes assinados no ledger) |"
        ),
        (
            f"| `M4` — Gate 1 (Primeiro Cliente Pagante) | `{m4['code_readiness']['status']}` "
            f"| `{m4['external_evidence']['status']}` | `{m4['overall_status']}` "
            f"| `{m4['external_evidence']['discovery_interviews_count']}/10` entrevistas, "
            f"`{m4['external_evidence']['partner_integrations_count']}` integrações de parceiros, "
            f"`{m4['external_evidence']['paying_customers_count']}` clientes pagantes |"
        ),
        (
            f"| `salesforce_crm_bridge` — Sandbox & Governança | `{sf['code_readiness']['status']}` "
            f"| `{sf['external_evidence']['status']}` | `{sf['overall_status']}` "
            f"| `org_compilation_verified={str(sf['external_evidence']['org_compilation_verified']).lower()}` "
            f"(`{len(sf['external_evidence']['sandbox_validation_evidence'])}` evidências de sandbox, "
            f"`{len(sf['external_evidence']['signed_evidence_bundles'])}` no ledger) |"
        ),
        (
            f"| `onprem_operational_signoffs` — Perfil On-Prem | `{onprem['code_readiness']['status']}` "
            f"| `{onprem['external_evidence']['status']}` | `{onprem['overall_status']}` "
            f"| `{onprem['external_evidence']['completed_signoffs_count']}/{onprem['external_evidence']['required_signoffs_count']}` "
            f"aprovações operacionais concluídas em `ONPREM-PRODUCTION-PROFILE.md` |"
        ),
        (
            f"| `windows_signed_release` — Release Windows Assinada | `{win['code_readiness']['status']}` "
            f"| `{win['external_evidence']['status']}` | `{win['overall_status']}` "
            f"| `all_actions_pinned={str(win['code_readiness']['all_actions_pinned']).lower()}`, "
            f"`cosign_job={str(win['code_readiness']['cosign_attestation_job_present']).lower()}`, "
            f"`{win['external_evidence']['verified_release_attestation_count']}` atestações de release verificadas |"
        ),
        (
            f"| `podman_runtime_containment` — Contenção Podman (22 vetores) | `{podman['code_readiness']['status']}` "
            f"| `{podman['external_evidence']['status']}` | `{podman['overall_status']}` "
            f"| `runtime_verified={str(podman['external_evidence']['runtime_verified']).lower()}` "
            f"(`{len(podman['external_evidence']['signed_evidence_bundles'])}` pacotes assinados no ledger) |"
        ),
        (
            f"| `acal_epistemic_qualification` — Qualificação Epistêmica ACAL (τ e ablação) | `{acal['code_readiness']['status']}` "
            f"| `{acal['external_evidence']['status']}` | `{acal['overall_status']}` "
            f"| `epistemic_qualified={str(acal['external_evidence']['epistemic_qualified']).lower()}` "
            f"(`{len(acal['external_evidence']['signed_evidence_bundles'])}` pacotes assinados no ledger) |"
        ),
        (
            f"| `aaca_algorithmic_competence` — Competência Algorítmica AACA (A1–A23, A-G0..A-G8) | `{aaca['code_readiness']['status']}` "
            f"| `{aaca['external_evidence']['status']}` | `{aaca['overall_status']}` "
            f"| `competence_verified={str(aaca['external_evidence']['competence_verified']).lower()}` "
            f"(`{len(aaca['external_evidence']['signed_evidence_bundles'])}` pacotes assinados no ledger) |"
        ),
        STATUS_SUMMARY_END,
    ]
    return "\n".join(lines)


def sync_status_md(root: Path, manifest: dict[str, Any]) -> None:
    status_path = root / STATUS_MD_REL
    raw_bytes = status_path.read_bytes()
    newline = "\r\n" if b"\r\n" in raw_bytes else "\n"
    normalized = raw_bytes.decode("utf-8").replace("\r\n", "\n")
    expected_block = render_status_summary_block(manifest)

    if STATUS_SUMMARY_START in normalized and STATUS_SUMMARY_END in normalized:
        pattern = re.compile(
            re.escape(STATUS_SUMMARY_START) + r".*?" + re.escape(STATUS_SUMMARY_END),
            re.DOTALL,
        )
        updated = pattern.sub(expected_block, normalized, count=1)
    else:
        lines = normalized.splitlines()
        if lines and lines[0].startswith("# "):
            updated = "\n".join([lines[0], "", expected_block, ""] + lines[1:]) + "\n"
        else:
            updated = expected_block + "\n\n" + normalized

    expected_fp = compute_release_surface_fingerprint(root, manifest)
    if STATUS_FINGERPRINT_RE.search(updated):

        def _replace_fingerprint(match: re.Match[str]) -> str:
            full = match.group(0)
            start = match.start(1) - match.start(0)
            end = match.end(1) - match.start(0)
            prefix = full[:start]
            suffix = full[end:]
            if not suffix and match.start() > 0 and updated[match.start() - 1] == "`":
                suffix = "`"
            return prefix + expected_fp + suffix

        updated = STATUS_FINGERPRINT_RE.sub(_replace_fingerprint, updated, count=1)

    status_path.write_bytes(updated.replace("\n", newline).encode("utf-8"))


def check_status_md_drift(root: Path, manifest: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    status_path = root / STATUS_MD_REL
    if not status_path.is_file():
        return [f"Missing status file: {STATUS_MD_REL}"]
    text = status_path.read_text(encoding="utf-8")
    normalized_text = text.replace("\r\n", "\n")

    # 0. Auto-generated release gate summary block integrity (rejects manual edits)
    expected_summary = render_status_summary_block(manifest)
    summary_match = re.search(
        re.escape(STATUS_SUMMARY_START) + r".*?" + re.escape(STATUS_SUMMARY_END),
        normalized_text,
        re.DOTALL,
    )
    if summary_match is None:
        errors.append(
            f"{STATUS_MD_REL} is missing the generated release gate summary block "
            f"({STATUS_SUMMARY_START} ... {STATUS_SUMMARY_END}). "
            "Run `python3 scripts/check_release_gates.py --sync-status`."
        )
    elif summary_match.group(0) != expected_summary:
        errors.append(
            f"Drift detected in {STATUS_MD_REL} release gate summary block: does not match {MANIFEST_REL}. "
            "Regenerate with `python3 scripts/check_release_gates.py --sync-status`."
        )

    # 1. Canonical Gate 0 verifier citation
    if CANONICAL_GATE0_VERIFIER_REL not in text:
        errors.append(
            f"{STATUS_MD_REL} does not cite the canonical Gate 0 verifier `{CANONICAL_GATE0_VERIFIER_REL}`"
        )

    # 2. Commercial billing code readiness vs stale read-only claim
    m4_code = manifest["gates"]["M4"]["code_readiness"]
    if m4_code["commercial_billing_present"] and m4_code["stripe_billing_ledger_present"]:
        stale_patterns = (
            r"permanece\s+inalterado\s*\([^)]*collects_payment\s*:\s*false",
            r"hardcod(?:es|ed)\s+`?collects_payment\s*:\s*false`?",
            r"faturamento\s+somente\s+leitura\s+preservado",
        )
        for pat in stale_patterns:
            if re.search(pat, text, re.IGNORECASE):
                errors.append(
                    f"{STATUS_MD_REL} contradicts `bill_commercial` (`collects_payment: true`) in "
                    f"`{PLATFORM_LIB_REL}` and `BillingLedger::build_invoice` in `{PLATFORM_BILLING_REL}`"
                )
                break
        if "bill_commercial" not in text:
            errors.append(
                f"{STATUS_MD_REL} must reference `bill_commercial` to reflect commercial billing code readiness"
            )
        if "billing.rs" not in text and "build_invoice" not in text:
            errors.append(
                f"{STATUS_MD_REL} must reference `billing.rs` / `build_invoice` to reflect Stripe billing ledger readiness"
            )

    # 3. Partner counts and external gate status alignment
    m1_ext = manifest["gates"]["M1"]["external_evidence"]
    m4_ext = manifest["gates"]["M4"]["external_evidence"]
    sf_ext = manifest["gates"]["salesforce_crm_bridge"]["external_evidence"]

    if m1_ext["status"] == "OPEN":
        if re.search(
            r"\b(?:M1|Gate\s*0)\b[^.\n]{0,40}\b(?:fechad[oa]|closed)\b", text, re.IGNORECASE
        ):
            errors.append(
                f"{STATUS_MD_REL} claims M1 / Gate 0 is closed while 0 valid third-party reports exist"
            )

    if m4_ext["status"] == "OPEN":
        if re.search(
            r"\b(?:M4|Gate\s*1)\b[^.\n]{0,40}\b(?:fechad[oa]|closed)\b", text, re.IGNORECASE
        ):
            errors.append(
                f"{STATUS_MD_REL} claims M4 / Gate 1 is closed while paying_customers_count is 0"
            )

    interviews_actual = m4_ext["discovery_interviews_count"]
    for match in re.finditer(r"`?(\d+)\s*/\s*10`?\s+entrevistas", text, re.IGNORECASE):
        claimed = int(match.group(1))
        if claimed != interviews_actual:
            errors.append(
                f"{STATUS_MD_REL} claims {claimed}/10 discovery interviews, but `{DESIGN_PARTNERS_REL}` records {interviews_actual}/10"
            )

    integrations_actual = m4_ext["partner_integrations_count"]
    for match in re.finditer(
        r"`?(\d+)`?\s+integraç(?:ões|ão|ao)\s+de\s+parceiros", text, re.IGNORECASE
    ):
        claimed = int(match.group(1))
        if claimed != integrations_actual:
            errors.append(
                f"{STATUS_MD_REL} claims {claimed} partner integrations, but `{DESIGN_PARTNERS_REL}` records {integrations_actual}"
            )

    paying_actual = m4_ext["paying_customers_count"]
    for match in re.finditer(r"`?(\d+)`?\s+clientes?\s+pagantes?", text, re.IGNORECASE):
        claimed = int(match.group(1))
        if claimed != paying_actual:
            errors.append(
                f"{STATUS_MD_REL} claims {claimed} paying customer(s), but `{DESIGN_PARTNERS_REL}` records {paying_actual}"
            )

    if sf_ext["status"] == "OPEN":
        if re.search(
            r"salesforce[^.\n]{0,60}\b(?:compilad[oa]\s+na\s+org|org\s+validation\s+closed|validado\s+em\s+org)\b",
            text,
            re.IGNORECASE,
        ):
            errors.append(
                f"{STATUS_MD_REL} claims Salesforce org validation passed while org_compilation_verified is false"
            )

    # 4. Tier separation: Technical Preview vs Commercial GA
    if "Technical Preview" not in text or "Commercial GA" not in text:
        errors.append(
            f"{STATUS_MD_REL} must explicitly distinguish `Technical Preview` from `Commercial GA` release tiers"
        )

    ga_tier = manifest.get("release_tier", {}).get("commercial_ga", {})
    if ga_tier.get("status") != "READY":
        if re.search(
            r"\bCommercial\s+GA\b[^.\n]{0,40}\b(?:pront[oa]|fechad[oa]|closed|ready)\b",
            text,
            re.IGNORECASE,
        ):
            errors.append(
                f"{STATUS_MD_REL} claims Commercial GA is ready/closed while commercial_ga blocking gates remain open"
            )

    # 5. Freshness fingerprint: fail when release workflows or config/release-gates.json change without updating docs/STATUS.md
    expected_fp = compute_release_surface_fingerprint(root, manifest)
    fp_match = STATUS_FINGERPRINT_RE.search(text)
    if fp_match is None:
        errors.append(
            f"{STATUS_MD_REL} is missing `release-status-fingerprint: {expected_fp}` for release workflows and `{MANIFEST_REL}`"
        )
    elif fp_match.group(1) != expected_fp:
        errors.append(
            f"{STATUS_MD_REL} freshness drift: recorded `release-status-fingerprint: {fp_match.group(1)}` "
            f"does not match current release workflows / `{MANIFEST_REL}` fingerprint `{expected_fp}`. "
            f"Update {STATUS_MD_REL} to reflect release gate or workflow changes."
        )

    return errors


def check_git_status_freshness(root: Path, base_ref: str) -> list[str]:
    proc = subprocess.run(
        ["git", "-C", str(root), "diff", "--name-only", f"{base_ref}...HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return [f"Unable to compute git diff against {base_ref!r}: {proc.stderr.strip()}"]
    changed = {line.strip() for line in proc.stdout.splitlines() if line.strip()}
    watched_changed = sorted(changed.intersection(FRESHNESS_WATCHED_PATHS))
    if watched_changed and STATUS_MD_REL not in changed:
        return [
            f"{STATUS_MD_REL} was not updated after modifying release gate/workflow file(s): "
            f"{', '.join(watched_changed)}"
        ]
    return []


def check_onprem_profile_drift(root: Path, manifest: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    profile_path = root / ONPREM_PROFILE_REL
    if not profile_path.is_file():
        return [f"Missing on-prem operational profile: {ONPREM_PROFILE_REL}"]
    onprem = manifest["gates"]["onprem_operational_signoffs"]
    found = onprem["code_readiness"]["found_signoffs_count"]
    required = onprem["code_readiness"]["required_signoffs_count"]
    if found != required:
        errors.append(
            f"{ONPREM_PROFILE_REL} defines {found} sign-off gate(s) in Section 6, expected {required}"
        )
    return errors


def _parse_workflow_jobs(workflow_text: str) -> dict[str, str]:
    """Extrai blocos de jobs de nível superior (`jobs:`) de um workflow YAML usando apenas stdlib."""
    jobs: dict[str, list[str]] = {}
    in_jobs = False
    current_job: str | None = None

    for raw_line in workflow_text.splitlines():
        stripped = raw_line.strip()
        if not in_jobs:
            if re.fullmatch(r"\Ajobs:\s*(?:#.*)?\Z", raw_line):
                in_jobs = True
            continue

        if raw_line and not raw_line[0].isspace() and not stripped.startswith("#"):
            break

        job_match = re.fullmatch(r"\A  ([A-Za-z0-9_-]+):\s*(?:#.*)?\Z", raw_line)
        if job_match:
            current_job = job_match.group(1)
            jobs[current_job] = []
            continue

        if current_job is not None:
            jobs[current_job].append(raw_line)

    return {job_id: "\n".join(lines) for job_id, lines in jobs.items()}


def _extract_job_needs(job_block: str) -> list[str]:
    """Extrai a lista de dependências `needs:` declaradas em um bloco de job YAML."""
    lines = job_block.splitlines()
    for idx, line in enumerate(lines):
        inline_list = re.fullmatch(r"\A    needs:\s*\[([^\]]*)\]\s*(?:#.*)?\Z", line)
        if inline_list:
            return [
                item.strip().strip("'\"")
                for item in inline_list.group(1).split(",")
                if item.strip().strip("'\"")
            ]
        inline_scalar = re.fullmatch(r"\A    needs:\s*([A-Za-z0-9_'\".-]+)\s*(?:#.*)?\Z", line)
        if inline_scalar:
            val = inline_scalar.group(1).strip("'\"")
            return [val] if val else []
        if re.fullmatch(r"\A    needs:\s*(?:#.*)?\Z", line):
            needs: list[str] = []
            for subline in lines[idx + 1 :]:
                stripped = subline.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                item_match = re.fullmatch(r"\A      -\s*([A-Za-z0-9_'\".-]+)\s*(?:#.*)?\Z", subline)
                if item_match:
                    needs.append(item_match.group(1).strip("'\""))
                    continue
                if len(subline) - len(subline.lstrip(" ")) <= 4:
                    break
            return needs
    return []


def _join_non_comment_lines(job_block: str) -> str:
    """Remove comentários YAML/shell e une continuações de linha (`\\`) em um bloco de job."""
    joined: list[str] = []
    pending = ""
    for raw_line in job_block.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            if pending:
                joined.append(pending)
                pending = ""
            continue
        combined = f"{pending} {stripped}" if pending else stripped
        if combined.endswith("\\"):
            pending = combined[:-1].rstrip()
        else:
            joined.append(combined)
            pending = ""
    if pending:
        joined.append(pending)
    return "\n".join(joined)


def _job_invokes_release_publish(job_block: str) -> bool:
    for raw_line in job_block.splitlines():
        if re.match(r"^    uses:\s*[^\n#]*" + re.escape(REUSABLE_RELEASE_PUBLISH_TOKEN), raw_line):
            return True
    return False


def _job_targets_production(job_block: str, workflow_text: str) -> bool:
    for raw_line in job_block.splitlines():
        env_match = re.fullmatch(r"\A    environment:\s*(.+?)\s*(?:#.*)?\Z", raw_line)
        if not env_match:
            continue
        env_val = env_match.group(1).strip().strip("'\"")
        if env_val == "production":
            return True
        if "inputs.environment" in env_val and re.search(
            r"\bproduction\b",
            workflow_text.split("\njobs:", 1)[0],
        ):
            return True
    return False


def _job_has_valid_evidence_ledger_commands(
    job_block: str,
    *,
    required_tier: str | None = None,
) -> list[str]:
    errors: list[str] = []
    normalized = _join_non_comment_lines(job_block)
    if not re.search(
        r"\bpython3?\s+scripts/check_release_gates\.py\b[^\n]*--check\b",
        normalized,
    ):
        errors.append("must run `scripts/check_release_gates.py --check`")
    eval_match = re.search(
        r"\bpython3?\s+scripts/verify_release_evidence\.py\b([^\n]*)",
        normalized,
    )
    if eval_match is None or "--evaluate-release-train" not in eval_match.group(1):
        errors.append("must run `scripts/verify_release_evidence.py --evaluate-release-train`")
    elif required_tier is not None and not re.search(
        rf"--tier(?:=|\s+){re.escape(required_tier)}\b",
        eval_match.group(1),
    ):
        errors.append(
            f"must invoke `verify_release_evidence.py --evaluate-release-train --tier {required_tier}`"
        )
    return errors


def check_release_workflow_ledger_gates(root: Path) -> list[str]:
    """Exige que todo workflow de publicação ou promoção em produção dependa do portão de ledger."""
    workflows_dir = root / ".github" / "workflows"
    if not workflows_dir.is_dir():
        return []

    errors: list[str] = []
    for wf_path in sorted(workflows_dir.glob("*.y*ml")):
        if wf_path.suffix not in {".yml", ".yaml"} or not wf_path.is_file():
            continue
        wf_rel = wf_path.relative_to(root).as_posix()
        text = wf_path.read_text(encoding="utf-8")
        jobs = _parse_workflow_jobs(text)
        if not jobs:
            continue

        protected_jobs: list[str] = []
        for job_id, job_block in jobs.items():
            if _job_invokes_release_publish(job_block) or _job_targets_production(job_block, text):
                protected_jobs.append(job_id)

        if not protected_jobs:
            continue

        expected_gate_job = (
            RELEASE_TRAIN_LEDGER_GATE_JOB
            if wf_rel == RELEASE_TRAIN_WORKFLOW_REL
            else RELEASE_TRAIN_GATE_JOB_ID
        )
        required_tier = REQUIRED_PUBLISH_PROMOTE_WORKFLOW_TIERS.get(wf_rel)

        gate_block = jobs.get(expected_gate_job)
        if gate_block is None:
            if wf_rel == RELEASE_TRAIN_WORKFLOW_REL:
                errors.append(
                    f"{wf_rel}: workflow publishes release or promotes to production "
                    f"({', '.join(protected_jobs)}) but is missing job `{expected_gate_job}` "
                    "executing `scripts/verify_release_evidence.py --evaluate-release-train`."
                )
            else:
                errors.append(
                    f"{wf_rel}: workflow publishes release or promotes to production "
                    f"({', '.join(protected_jobs)}) but is missing job `{expected_gate_job}` "
                    f"calling `{REUSABLE_RELEASE_TRAIN_GATE_USES}`."
                )
            continue

        if wf_rel == RELEASE_TRAIN_WORKFLOW_REL:
            for cmd_err in _job_has_valid_evidence_ledger_commands(
                gate_block, required_tier=required_tier
            ):
                errors.append(f"{wf_rel}: job `{expected_gate_job}` {cmd_err}.")
        else:
            if not re.search(
                r"^    uses:\s*" + re.escape(REUSABLE_RELEASE_TRAIN_GATE_USES) + r"\s*(?:#.*)?$",
                gate_block,
                re.MULTILINE,
            ):
                errors.append(
                    f"{wf_rel}: job `{expected_gate_job}` must call `{REUSABLE_RELEASE_TRAIN_GATE_USES}`."
                )
            if required_tier is not None and not re.search(
                rf"^      tier:\s*['\"]?{re.escape(required_tier)}['\"]?\s*(?:#.*)?$",
                gate_block,
                re.MULTILINE,
            ):
                errors.append(
                    f"{wf_rel}: job `{expected_gate_job}` must pass `with.tier: {required_tier}`."
                )

        for job_id in protected_jobs:
            needs = _extract_job_needs(jobs[job_id])
            if expected_gate_job not in needs:
                errors.append(
                    f"{wf_rel}: job `{job_id}` must list `{expected_gate_job}` in `needs:` "
                    f"(found: {needs!r})."
                )

    return errors


def check_manifest_file_drift(root: Path, computed_manifest: dict[str, Any]) -> list[str]:
    manifest_path = root / MANIFEST_REL
    if not manifest_path.is_file():
        return [f"Missing committed release gate manifest: {MANIFEST_REL}"]
    try:
        committed = loads_strict_json_object(
            manifest_path.read_text(encoding="utf-8"),
            context=MANIFEST_REL,
        )
    except Exception as exc:
        return [f"Failed to parse {MANIFEST_REL}: {exc}"]
    if committed != computed_manifest:
        return [
            f"Drift detected in {MANIFEST_REL}: committed manifest does not match computed gate state. "
            "Regenerate with `python scripts/check_release_gates.py --write-manifest`."
        ]
    return []


def format_manifest_json(manifest: dict[str, Any]) -> str:
    return json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"


def _load_workflow_yaml(path: Path) -> dict[str, Any]:
    """Carrega um workflow GitHub Actions via PyYAML ou fallback stdlib."""
    import check_workflow_permissions as cwp  # noqa: PLC0415

    parsed = cwp._load_yaml_document(path.read_text(encoding="utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError(f"Workflow YAML raiz inválido em {path}: esperado mapeamento.")
    return parsed


def _normalize_job_needs(raw_needs: Any) -> list[str]:
    if isinstance(raw_needs, str):
        cleaned = raw_needs.strip()
        return [cleaned] if cleaned else []
    if isinstance(raw_needs, list):
        return [str(item).strip() for item in raw_needs if str(item).strip()]
    return []


def check_reusable_release_train_gate_contract(root: Path = DEFAULT_ROOT) -> list[str]:
    """Valida o contrato `workflow_call` de `release-train-gate.yml` e seus workflows chamadores."""
    errors: list[str] = []

    gate_path = root / RELEASE_TRAIN_WORKFLOW_REL
    if not gate_path.is_file():
        return [f"Workflow obrigatório do portão ausente: {RELEASE_TRAIN_WORKFLOW_REL}"]

    gate_text = gate_path.read_text(encoding="utf-8")
    try:
        gate_doc = _load_workflow_yaml(gate_path)
    except Exception as exc:
        return [f"Falha ao analisar YAML de {RELEASE_TRAIN_WORKFLOW_REL}: {exc}"]

    on_block = gate_doc.get("on")
    if on_block is None:
        on_block = gate_doc.get(True)

    workflow_call = on_block.get("workflow_call") if isinstance(on_block, dict) else None
    if not isinstance(workflow_call, dict):
        errors.append(
            f"{RELEASE_TRAIN_WORKFLOW_REL} deve expor o gatilho `workflow_call` com inputs `tier` e `tag`."
        )
    else:
        call_inputs = workflow_call.get("inputs")
        if not isinstance(call_inputs, dict):
            errors.append(
                f"{RELEASE_TRAIN_WORKFLOW_REL} deve declarar `workflow_call.inputs` contendo `tier` e `tag`."
            )
        else:
            for required_input in ("tier", "tag"):
                if required_input not in call_inputs:
                    errors.append(
                        f"{RELEASE_TRAIN_WORKFLOW_REL} deve declarar `workflow_call.inputs.{required_input}`."
                    )

    if "scripts/check_release_gates.py --check" not in gate_text:
        errors.append(
            f"{RELEASE_TRAIN_WORKFLOW_REL} deve executar `scripts/check_release_gates.py --check`."
        )
    if (
        "scripts/verify_release_evidence.py" not in gate_text
        or "--evaluate-release-train" not in gate_text
        or "--tier" not in gate_text
    ):
        errors.append(
            f"{RELEASE_TRAIN_WORKFLOW_REL} deve executar `scripts/verify_release_evidence.py --evaluate-release-train --tier ...`."
        )

    for rel_path, spec in RELEASE_TRAIN_CALLER_CONTRACT.items():
        wf_path = root / rel_path
        if not wf_path.is_file():
            errors.append(f"Workflow chamador obrigatório ausente: {rel_path}")
            continue
        try:
            wf_doc = _load_workflow_yaml(wf_path)
        except Exception as exc:
            errors.append(f"Falha ao analisar YAML de {rel_path}: {exc}")
            continue

        jobs = wf_doc.get("jobs")
        if not isinstance(jobs, dict):
            errors.append(f"{rel_path} não declara bloco `jobs` válido.")
            continue

        gate_job_id = str(spec["gate_job"])
        expected_tier = str(spec["expected_tier"])
        dependent_job_id = str(spec["dependent_job"])
        require_prod_cond = bool(spec["require_production_condition"])

        gate_job = jobs.get(gate_job_id)
        if not isinstance(gate_job, dict):
            errors.append(
                f"{rel_path} deve declarar o job `{gate_job_id}` chamando `{REUSABLE_RELEASE_TRAIN_GATE_USES}`."
            )
        else:
            uses_val = str(gate_job.get("uses", "")).strip()
            if uses_val != REUSABLE_RELEASE_TRAIN_GATE_USES:
                errors.append(
                    f"{rel_path} job `{gate_job_id}` deve usar `{REUSABLE_RELEASE_TRAIN_GATE_USES}`, obtido {uses_val!r}."
                )
            with_block = gate_job.get("with")
            tier_val = (
                str(with_block.get("tier", "")).strip() if isinstance(with_block, dict) else ""
            )
            if tier_val != expected_tier:
                errors.append(
                    f"{rel_path} job `{gate_job_id}` deve passar `with.tier: {expected_tier}`, obtido {tier_val!r}."
                )
            if require_prod_cond:
                cond = str(gate_job.get("if", ""))
                if (
                    "inputs.environment == 'production'" not in cond
                    and 'inputs.environment == "production"' not in cond
                ):
                    errors.append(
                        f"{rel_path} job `{gate_job_id}` deve ser condicional a `inputs.environment == 'production'`."
                    )

        dep_job = jobs.get(dependent_job_id)
        if not isinstance(dep_job, dict):
            errors.append(f"{rel_path} deve declarar o job `{dependent_job_id}`.")
        else:
            dep_needs = _normalize_job_needs(dep_job.get("needs"))
            if gate_job_id not in dep_needs:
                errors.append(
                    f"{rel_path} job `{dependent_job_id}` deve listar `{gate_job_id}` em `needs` (atual: {dep_needs!r})."
                )
            if require_prod_cond:
                dep_cond = str(dep_job.get("if", ""))
                if f"needs.{gate_job_id}.result == 'success'" not in dep_cond and (
                    f'needs.{gate_job_id}.result == "success"' not in dep_cond
                ):
                    errors.append(
                        f"{rel_path} job `{dependent_job_id}` deve exigir `needs.{gate_job_id}.result == 'success'` para promoção em `production`."
                    )

    return errors


def run_all_checks(
    root: Path = DEFAULT_ROOT, *, base_ref: str | None = None
) -> tuple[dict[str, Any], list[str]]:
    manifest = build_release_gate_manifest(root)
    errors: list[str] = []
    errors.extend(check_manifest_file_drift(root, manifest))
    errors.extend(check_status_md_drift(root, manifest))
    errors.extend(check_onprem_profile_drift(root, manifest))
    errors.extend(check_reusable_release_train_gate_contract(root))
    errors.extend(check_release_workflow_ledger_gates(root))
    if base_ref:
        errors.extend(check_git_status_freshness(root, base_ref))
    return manifest, errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Emit deterministic release gate manifest and verify docs/STATUS.md and manifest drift."
    )
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT, help="Repository root path.")
    parser.add_argument(
        "--emit-manifest", action="store_true", help="Print deterministic manifest JSON to stdout."
    )
    parser.add_argument(
        "--write-manifest",
        action="store_true",
        help="Write computed deterministic manifest JSON to config/release-gates.json.",
    )
    parser.add_argument(
        "--sync-status",
        action="store_true",
        help="Synchronize the generated release gate summary block in docs/STATUS.md.",
    )
    parser.add_argument(
        "--sync",
        action="store_true",
        help="Write config/release-gates.json and synchronize the generated release gate summary block in docs/STATUS.md.",
    )
    parser.add_argument(
        "--print-status-fingerprint",
        action="store_true",
        help="Print the expected release-status-fingerprint for docs/STATUS.md.",
    )
    parser.add_argument(
        "--base-ref",
        default=None,
        help="Optional git base ref to verify docs/STATUS.md changed alongside release workflows or config/release-gates.json.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Fail non-zero if config/release-gates.json, docs/STATUS.md, or ONPREM-PRODUCTION-PROFILE.md drifts.",
    )
    args = parser.parse_args(argv)

    root = args.root.resolve()
    manifest = build_release_gate_manifest(root)

    if args.write_manifest or args.sync:
        out_path = root / MANIFEST_REL
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(format_manifest_json(manifest), encoding="utf-8")

    if args.sync_status or args.sync:
        sync_status_md(root, manifest)

    if args.print_status_fingerprint:
        print(compute_release_surface_fingerprint(root, manifest))
        if not args.check and not args.emit_manifest:
            return 0

    if args.emit_manifest:
        sys.stdout.write(format_manifest_json(manifest))
        if not args.check:
            return 0

    if args.check or (
        not args.emit_manifest
        and not args.write_manifest
        and not args.sync_status
        and not args.sync
        and not args.print_status_fingerprint
    ):
        _, errors = run_all_checks(root, base_ref=args.base_ref)
        if errors:
            print(f"FAIL: Release gate drift detected ({len(errors)} error(s)):", file=sys.stderr)
            for err in errors:
                print(f"  - {err}", file=sys.stderr)
            return 1
        gates = manifest["gates"]
        tiers = manifest["release_tier"]
        print(
            "PASS: Release gate manifest and docs/STATUS.md are aligned "
            f"(technical_preview={tiers['technical_preview']['status']}, "
            f"commercial_ga={tiers['commercial_ga']['status']}, "
            f"M1={gates['M1']['overall_status']}, "
            f"M4={gates['M4']['overall_status']}, "
            f"salesforce_crm_bridge={gates['salesforce_crm_bridge']['overall_status']}, "
            f"onprem_operational_signoffs={gates['onprem_operational_signoffs']['overall_status']}, "
            f"windows_signed_release={gates['windows_signed_release']['overall_status']}, "
            f"podman_runtime_containment={gates['podman_runtime_containment']['overall_status']}, "
            f"acal_epistemic_qualification={gates['acal_epistemic_qualification']['overall_status']}, "
            f"aaca_algorithmic_competence={gates['aaca_algorithmic_competence']['overall_status']})"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
