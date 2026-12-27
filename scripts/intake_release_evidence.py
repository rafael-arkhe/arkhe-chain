#!/usr/bin/env python3
"""Guided, fail-closed intake and bundle packaging for Arkhe release evidence ledger.

Supports all release evidence gates:
- M1 (Gate 0 independent third-party audit report -> arkhe-evidence-m1-audit/v1)
- M4 (Commercial paying customer onboarding -> arkhe-evidence-m4-payment/v1 + design-partners.md sync)
- Salesforce CRM Bridge (live sandbox validation -> arkhe-evidence-salesforce-sandbox/v1)
- Windows Signed Release (Authenticode + Cosign OIDC -> arkhe-evidence-windows-release/v1)
- Podman Runtime Containment (22-vector crun verification -> arkhe-evidence-podman-containment/v1)
- On-Prem Production Profile (6 customer-host operational sign-offs -> arkhe-evidence-onprem-rehearsals/v1)
- On-Prem Ephemeral Staging (6 staging checks -> environment_tier='ephemeral_staging', non-qualifying for GA)

Guardrails:
- Always verifies bundles via scripts/verify_release_evidence.py before writing to evidence/release-ledger/.
- Never fabricates signatures, third-party audits, paying customers, or customer-host sign-offs.
- Synchronizes config/release-gates.json and docs/STATUS.md deterministically via scripts/check_release_gates.py.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import re
import shutil
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import check_release_gates as rg  # noqa: E402
import verify_release_evidence as ev  # noqa: E402
from verify_federation_contract import loads_strict_json_object  # noqa: E402

GATE_SUBDIRS: dict[str, str] = {
    "M1": "m1",
    "M4": "m4",
    "salesforce_crm_bridge": "salesforce",
    "windows_signed_release": "windows",
    "podman_runtime_containment": "podman",
    "onprem_production_profile": "onprem",
    "acal_epistemic_qualification": "acal",
    "aaca_algorithmic_competence": "aaca",
    "onprem_staging_rehearsal": "onprem-staging",
}

SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


def _utc_now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _sanitize_name(name: str) -> str:
    cleaned = SAFE_FILENAME_RE.sub("-", name.strip()).strip("-.")
    return cleaned or "evidence-bundle"


def _load_canonical_gate0_verifier(root: Path) -> Any:
    verifier_path = root / rg.CANONICAL_GATE0_VERIFIER_REL
    spec = importlib.util.spec_from_file_location("_arkhe_intake_verify_gate0", verifier_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load canonical Gate 0 verifier: {verifier_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def attach_signature_metadata(
    payload: dict[str, Any],
    *,
    signature_scheme: str,
    signer_identity: str,
    signed_at_utc: str | None = None,
    oidc_issuer: str | None = None,
    certificate_identity: str | None = None,
    cosign_bundle_path: str | None = None,
    public_key_id: str | None = None,
    signature_hex: str | None = None,
    git_commit: str | None = None,
    workload_id: str | None = None,
    trusted_base_manifest_sha256: str | None = None,
) -> dict[str, Any]:
    """Attach canonical signature envelope metadata (digest computed over canonical payload)."""
    bundle = {k: v for k, v in payload.items() if k != "signature"}
    resolved_commit = git_commit or bundle.get("commit_sha") or bundle.get("target_commit_sha")
    sig: dict[str, Any] = {
        "schema": ev.SIGNATURE_SCHEMA,
        "signature_scheme": signature_scheme,
        "payload_sha256": ev.compute_canonical_payload_sha256(bundle),
        "signer_identity": signer_identity,
        "signed_at_utc": signed_at_utc or _utc_now_iso(),
    }
    if resolved_commit is not None:
        sig["git_commit"] = resolved_commit
    if workload_id is not None:
        sig["workload_id"] = workload_id
    if trusted_base_manifest_sha256 is not None:
        sig["trusted_base_manifest_sha256"] = trusted_base_manifest_sha256
    if signature_scheme == "cosign-oidc-bundle-v0.3":
        if oidc_issuer:
            sig["oidc_issuer"] = oidc_issuer
        if certificate_identity:
            sig["certificate_identity"] = certificate_identity
        if cosign_bundle_path:
            sig["cosign_bundle_path"] = cosign_bundle_path
    elif signature_scheme == "ed25519-detached-v1":
        if public_key_id:
            sig["public_key_id"] = public_key_id
        if signature_hex:
            sig["signature_hex"] = signature_hex
    bundle["signature"] = sig
    return bundle


def build_m1_bundle_from_report(
    report_path: Path,
    *,
    root: Path = ROOT,
    results_md: Path | None = None,
    signature_scheme: str = "cosign-oidc-bundle-v0.3",
    signer_identity: str = "",
    oidc_issuer: str | None = None,
    certificate_identity: str | None = None,
    cosign_bundle_path: str | None = None,
    public_key_id: str | None = None,
    signature_hex: str | None = None,
    signed_at_utc: str | None = None,
    packages_cognitive_modules: bool = False,
    workload_id: str | None = None,
    trusted_base_manifest_sha256: str | None = None,
    prereg_manifest_ref: dict[str, Any] | None = None,
    trusted_base_manifest: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Validate a submitted Gate 0 report via canonical verifier and build an M1 evidence bundle."""
    verifier = _load_canonical_gate0_verifier(root)
    resolved_results = results_md if results_md is not None else (root / rg.PHASE_B_RESULTS_REL)
    report_check = verifier.validate_gate0_report(
        report_path,
        results_md_path=resolved_results if resolved_results.is_file() else None,
        require_sigstore=True,
    )
    if report_check.get("eligible_to_close_m1") is not True:
        raise ValueError(
            "Gate 0 report failed canonical verification: "
            + "; ".join(str(e) for e in report_check.get("errors", ["unknown error"]))
        )

    rel_report = (
        report_path.resolve().relative_to(root.resolve()).as_posix()
        if report_path.resolve().is_relative_to(root.resolve())
        else report_path.name
    )
    payload: dict[str, Any] = {
        "schema": ev.SCHEMA_M1,
        "authority": False,
        "gate": "M1",
        "release_tag": str(report_check.get("expected_tag") or verifier.DEFAULT_EXPECTED_TAG),
        "commit_sha": str(report_check.get("expected_commit") or verifier.DEFAULT_EXPECTED_COMMIT),
        "ci_run_id": str(report_check.get("expected_run_id") or verifier.DEFAULT_EXPECTED_RUN_ID),
        "auditor": str(report_check["auditor"]),
        "executed_at_utc": str(report_check["executed_at_utc"]),
        "os_arch": str(report_check["os_arch"]),
        "archive": str(report_check["archive"]),
        "archive_sha256": str(report_check["sha256"]).lower(),
        "report_path": rel_report,
        "report_sha256": _sha256_file(report_path),
        "verdicts_checked": int(report_check["verdicts_checked"]),
        "verdicts_passed": int(report_check["verdicts_passed"]),
        "sigstore_verified": bool(report_check["sigstore_verified"]),
        "independence_confirmed": True,
        "clean_environment_confirmed": True,
        "no_private_secrets_confirmed": True,
        "packages_cognitive_modules": bool(packages_cognitive_modules),
    }
    if prereg_manifest_ref is not None:
        payload[ev.PREREG_MANIFEST_REF_KEY] = prereg_manifest_ref
    if trusted_base_manifest is not None:
        payload[ev.TRUSTED_BASE_MANIFEST_KEY] = trusted_base_manifest
    bundle = attach_signature_metadata(
        payload,
        signature_scheme=signature_scheme,
        signer_identity=signer_identity or str(report_check["auditor"]),
        signed_at_utc=signed_at_utc,
        oidc_issuer=oidc_issuer,
        certificate_identity=certificate_identity,
        cosign_bundle_path=cosign_bundle_path,
        public_key_id=public_key_id,
        signature_hex=signature_hex,
        git_commit=payload["commit_sha"],
        workload_id=workload_id,
        trusted_base_manifest_sha256=trusted_base_manifest_sha256,
    )
    return bundle, report_check


def build_m4_bundle(
    *,
    invoice_id: str,
    payer_organization: str,
    payment_reference: str,
    settlement_adapter: str,
    settled_at_utc: str,
    production_receipt_id: str,
    trust_root_purpose: str,
    witness: str,
    prereg_manifest_ref: dict[str, Any],
    trusted_base_manifest: dict[str, Any],
    signature_scheme: str = "cosign-oidc-bundle-v0.3",
    signer_identity: str = "",
    oidc_issuer: str | None = None,
    certificate_identity: str | None = None,
    cosign_bundle_path: str | None = None,
    public_key_id: str | None = None,
    signature_hex: str | None = None,
    signed_at_utc: str | None = None,
    packages_cognitive_modules: bool = False,
    acal_epistemic_attestation: dict[str, Any] | None = None,
    epistemic_label: str | None = None,
    git_commit: str | None = None,
    workload_id: str | None = None,
    trusted_base_manifest_sha256: str | None = None,
) -> dict[str, Any]:
    """Build an arkhe-evidence-m4-payment/v1 bundle with explicit TCB manifest and prereg ref."""
    payload: dict[str, Any] = {
        "schema": ev.SCHEMA_M4,
        "authority": False,
        "gate": "M4",
        "invoice_id": invoice_id,
        "invoice_status": "issued",
        "collects_payment": True,
        "payer_organization": payer_organization,
        "payment_reference": payment_reference,
        "settlement_adapter": settlement_adapter,
        "settled_at_utc": settled_at_utc,
        "production_receipt_id": production_receipt_id,
        "production_receipt_overall": "PASS",
        "trust_root_purpose": trust_root_purpose,
        "reconcile_ok": True,
        "witness": witness,
        "packages_cognitive_modules": bool(packages_cognitive_modules),
        ev.PREREG_MANIFEST_REF_KEY: prereg_manifest_ref,
        ev.TRUSTED_BASE_MANIFEST_KEY: trusted_base_manifest,
    }
    if epistemic_label is not None:
        payload["epistemic_label"] = epistemic_label
    if acal_epistemic_attestation is not None:
        payload["acal_epistemic_attestation"] = acal_epistemic_attestation
    return attach_signature_metadata(
        payload,
        signature_scheme=signature_scheme,
        signer_identity=signer_identity or witness,
        signed_at_utc=signed_at_utc,
        oidc_issuer=oidc_issuer,
        certificate_identity=certificate_identity,
        cosign_bundle_path=cosign_bundle_path,
        public_key_id=public_key_id,
        signature_hex=signature_hex,
        git_commit=git_commit,
        workload_id=workload_id,
        trusted_base_manifest_sha256=trusted_base_manifest_sha256,
    )


def build_salesforce_bundle_from_validation(
    validation_json: Path,
    *,
    commit_sha: str,
    ci_run_id: str,
    signer_identity: str,
    oidc_issuer: str = "https://token.actions.githubusercontent.com",
    certificate_identity: str = "",
    cosign_bundle_path: str | None = None,
    signed_at_utc: str | None = None,
    workload_id: str | None = None,
    trusted_base_manifest_sha256: str | None = None,
) -> dict[str, Any]:
    """Build an arkhe-evidence-salesforce-sandbox/v1 bundle from validate-sandbox.py output."""
    raw = loads_strict_json_object(
        validation_json.read_text(encoding="utf-8"),
        context="Salesforce validation JSON",
    )

    payload: dict[str, Any] = {
        "schema": ev.SCHEMA_SALESFORCE,
        "authority": False,
        "gate": "salesforce_crm_bridge",
        "sandbox_org_id": str(raw.get("sandbox_org_id") or raw.get("org_id") or ""),
        "is_sandbox": bool(raw.get("is_sandbox")),
        "salesforce_compilation_verified": bool(raw.get("salesforce_compilation_verified")),
        "passed": bool(raw.get("passed")),
        "synthetic": bool(raw.get("synthetic", False)),
        "check_only": bool(raw.get("check_only", True)),
        "test_level": str(raw.get("test_level") or "RunLocalTests"),
        "apex_coverage_percent": raw.get("apex_coverage_percent", 0),
        "executed_at_utc": str(raw.get("executed_at_utc") or _utc_now_iso()),
        "commit_sha": commit_sha.lower(),
        "ci_run_id": str(ci_run_id),
        "validation_artifact_sha256": _sha256_file(validation_json),
    }
    return attach_signature_metadata(
        payload,
        signature_scheme="cosign-oidc-bundle-v0.3",
        signer_identity=signer_identity,
        signed_at_utc=signed_at_utc,
        oidc_issuer=oidc_issuer,
        certificate_identity=certificate_identity,
        cosign_bundle_path=cosign_bundle_path,
        git_commit=payload["commit_sha"],
        workload_id=workload_id,
        trusted_base_manifest_sha256=trusted_base_manifest_sha256,
    )


def build_windows_bundle(
    *,
    release_tag: str,
    version: str,
    commit_sha: str,
    ci_run_id: str,
    signing_provider: str,
    sha256sums_path: Path,
    authenticode_verified: bool,
    cosign_attestation_verified: bool,
    signer_identity: str,
    oidc_issuer: str = "https://token.actions.githubusercontent.com",
    certificate_identity: str = "",
    cosign_bundle_path: str | None = None,
    executed_at_utc: str | None = None,
    signed_at_utc: str | None = None,
    workload_id: str | None = None,
    trusted_base_manifest_sha256: str | None = None,
) -> dict[str, Any]:
    """Build an arkhe-evidence-windows-release/v1 bundle from verified Windows release outputs."""
    payload: dict[str, Any] = {
        "schema": ev.SCHEMA_WINDOWS,
        "authority": False,
        "gate": "windows_signed_release",
        "release_tag": release_tag,
        "version": version,
        "commit_sha": commit_sha.lower(),
        "ci_run_id": str(ci_run_id),
        "signing_provider": signing_provider,
        "authenticode_verified": bool(authenticode_verified),
        "cosign_attestation_verified": bool(cosign_attestation_verified),
        "synthetic": False,
        "sha256sums_sha256": _sha256_file(sha256sums_path),
        "executed_at_utc": executed_at_utc or _utc_now_iso(),
    }
    return attach_signature_metadata(
        payload,
        signature_scheme="cosign-oidc-bundle-v0.3",
        signer_identity=signer_identity,
        signed_at_utc=signed_at_utc,
        oidc_issuer=oidc_issuer,
        certificate_identity=certificate_identity,
        cosign_bundle_path=cosign_bundle_path,
        git_commit=payload["commit_sha"],
        workload_id=workload_id,
        trusted_base_manifest_sha256=trusted_base_manifest_sha256,
    )


def build_podman_bundle_from_report(
    report_json: Path,
    *,
    release_tag: str,
    commit_sha: str,
    ci_run_id: str,
    runner_os: str,
    podman_version: str,
    oci_runtime: str,
    signer_identity: str,
    oidc_issuer: str = "https://token.actions.githubusercontent.com",
    certificate_identity: str = "",
    cosign_bundle_path: str | None = None,
    signed_at_utc: str | None = None,
    workload_id: str | None = None,
    trusted_base_manifest_sha256: str | None = None,
) -> dict[str, Any]:
    """Build an arkhe-evidence-podman-containment/v1 bundle from runtime_containment.py verify report."""
    raw = loads_strict_json_object(
        report_json.read_text(encoding="utf-8"),
        context="Podman verification report",
    )

    vectors = raw.get("vectors", [])
    if isinstance(vectors, list) and vectors:
        vectors_total = len(vectors)
        vectors_passed = sum(
            1 for v in vectors if isinstance(v, dict) and v.get("status") == "PASS"
        )
    else:
        vectors_total = int(raw.get("vectors_total", 0))
        vectors_passed = int(raw.get("vectors_passed", 0))

    seccomp_sha = str(
        raw.get("seccomp_profile_sha256") or (raw.get("seccomp") or {}).get("actual_sha256") or ""
    ).lower()
    cleanup_ok = bool(
        raw.get("cleanup_confirmed")
        if "cleanup_confirmed" in raw
        else (raw.get("cleanup") or {}).get("clean", False)
    )
    payload: dict[str, Any] = {
        "schema": ev.SCHEMA_PODMAN,
        "authority": False,
        "gate": "podman_runtime_containment",
        "release_tag": release_tag,
        "commit_sha": commit_sha.lower(),
        "ci_run_id": str(ci_run_id),
        "runner_os": runner_os,
        "podman_version": podman_version,
        "oci_runtime": oci_runtime,
        "rootless": bool(raw.get("rootless", True)),
        "seccomp_profile_sha256": seccomp_sha,
        "vectors_total": vectors_total,
        "vectors_passed": vectors_passed,
        "cleanup_confirmed": cleanup_ok,
        "runtime_verified": bool(raw.get("runtime_verified", False)),
        "synthetic": bool(raw.get("synthetic", False)),
        "verification_report_sha256": _sha256_file(report_json),
        "executed_at_utc": str(
            raw.get("executed_at_utc") or raw.get("verified_at_utc") or _utc_now_iso()
        ),
    }
    if ev.TARGET_SANDBOX_OOD_EVIDENCE_KEY in raw:
        payload[ev.TARGET_SANDBOX_OOD_EVIDENCE_KEY] = raw[ev.TARGET_SANDBOX_OOD_EVIDENCE_KEY]
    return attach_signature_metadata(
        payload,
        signature_scheme="cosign-oidc-bundle-v0.3",
        signer_identity=signer_identity,
        signed_at_utc=signed_at_utc,
        oidc_issuer=oidc_issuer,
        certificate_identity=certificate_identity,
        cosign_bundle_path=cosign_bundle_path,
        git_commit=payload["commit_sha"],
        workload_id=workload_id,
        trusted_base_manifest_sha256=trusted_base_manifest_sha256,
    )


def build_onprem_staging_bundle(
    rehearsals_json: Path,
    *,
    target_commit_sha: str,
    target_host_id: str,
    signer_identity: str,
    oidc_issuer: str = "https://token.actions.githubusercontent.com",
    certificate_identity: str = "",
    cosign_bundle_path: str | None = None,
    signed_at_utc: str | None = None,
    workload_id: str | None = None,
    trusted_base_manifest_sha256: str | None = None,
) -> dict[str, Any]:
    """Build an ephemeral_staging on-prem rehearsal bundle (NEVER closes customer_production)."""
    rehearsals = loads_strict_json_object(
        rehearsals_json.read_text(encoding="utf-8"),
        context="rehearsals_json",
    )

    payload: dict[str, Any] = {
        "schema": ev.SCHEMA_ONPREM,
        "authority": False,
        "gate": "onprem_production_profile",
        "profile_ref": ev.ONPREM_PROFILE_REF,
        "target_commit_sha": target_commit_sha.lower(),
        "target_host_id": target_host_id,
        "environment_tier": "ephemeral_staging",
        "rehearsals": rehearsals,
    }
    return attach_signature_metadata(
        payload,
        signature_scheme="cosign-oidc-bundle-v0.3",
        signer_identity=signer_identity,
        signed_at_utc=signed_at_utc,
        oidc_issuer=oidc_issuer,
        certificate_identity=certificate_identity,
        cosign_bundle_path=cosign_bundle_path,
        git_commit=payload["target_commit_sha"],
        workload_id=workload_id,
        trusted_base_manifest_sha256=trusted_base_manifest_sha256,
    )


def sync_design_partners_m4(root: Path, m4_bundle: dict[str, Any]) -> bool:
    """Record a verified M4 commercial payment row into docs/mercado/design-partners.md Section 5."""
    partners_path = root / rg.DESIGN_PARTNERS_REL
    if not partners_path.is_file():
        return False

    date_str = str(m4_bundle["settled_at_utc"])[:10]
    payer = str(m4_bundle["payer_organization"]).replace("|", "/").strip()
    pay_ref = str(m4_bundle["payment_reference"]).replace("|", "/").strip()
    receipt_id = str(m4_bundle["production_receipt_id"]).replace("|", "/").strip()
    overall = str(m4_bundle["production_receipt_overall"]).strip()
    witness = str(m4_bundle["witness"]).replace("|", "/").strip()
    new_row = f"| {date_str} | {payer} | {pay_ref} | {receipt_id} | {overall} | {witness} |"

    raw_bytes = partners_path.read_bytes()
    newline = "\r\n" if b"\r\n" in raw_bytes else "\n"
    text = raw_bytes.decode("utf-8").replace("\r\n", "\n")

    if pay_ref in text and receipt_id in text:
        return False

    blank_row = "\n| | | | | | |\n"
    if blank_row in text:
        updated = text.replace(blank_row, f"\n{new_row}\n", 1)
    else:
        marker = "## 5. Gate 1"
        idx = text.find(marker)
        if idx == -1:
            return False
        table_sep = "|---|---|---|---|---|---|"
        sep_idx = text.find(table_sep, idx)
        if sep_idx == -1:
            return False
        insert_pos = sep_idx + len(table_sep)
        updated = text[:insert_pos] + f"\n{new_row}" + text[insert_pos:]

    partners_path.write_bytes(updated.replace("\n", newline).encode("utf-8"))
    return True


def ingest_verified_bundle(
    bundle_path: Path,
    *,
    root: Path = ROOT,
    sigstore_bundle_path: Path | None = None,
    target_filename: str | None = None,
    sync_design_partners: bool = False,
    sync_manifest: bool = True,
) -> dict[str, Any]:
    """Verify a signed evidence bundle offline and commit it into evidence/release-ledger/<gate>/."""
    raw = loads_strict_json_object(
        bundle_path.read_text(encoding="utf-8"),
        context="Evidence bundle",
    )

    # Stage copy alongside sigstore bundle if provided separately so offline DSSE verification checks it.
    verify_result = ev.verify_evidence_file(bundle_path)
    if not verify_result["ok"]:
        return {
            "ok": False,
            "ingested_path": None,
            "verification": verify_result,
        }

    gate = str(verify_result["gate"])
    subdir = GATE_SUBDIRS.get(gate)
    if subdir is None:
        raise ValueError(f"Unsupported gate for ledger ingestion: {gate!r}")

    ledger_subdir = root / rg.EVIDENCE_LEDGER_REL / subdir
    ledger_subdir.mkdir(parents=True, exist_ok=True)

    stem = _sanitize_name(target_filename or bundle_path.stem)
    if not stem.endswith(".json"):
        dest_name = f"{stem}.json"
    else:
        dest_name = stem
    dest_path = ledger_subdir / dest_name

    # Handle companion Cosign .sigstore.json bundle if referenced or passed explicitly
    sig = raw.get("signature", {})
    copied_sigstore: str | None = None
    src_sigstore = sigstore_bundle_path
    if (
        src_sigstore is None
        and isinstance(sig, dict)
        and isinstance(sig.get("cosign_bundle_path"), str)
    ):
        candidate = (bundle_path.parent / sig["cosign_bundle_path"]).resolve()
        if candidate.is_file():
            src_sigstore = candidate

    if src_sigstore is not None:
        if not src_sigstore.is_file():
            raise FileNotFoundError(f"Sigstore bundle not found: {src_sigstore}")
        dest_sigstore = ledger_subdir / f"{dest_name}.sigstore.json"
        shutil.copy2(src_sigstore, dest_sigstore)
        copied_sigstore = dest_sigstore.relative_to(root).as_posix()
        # Update cosign_bundle_path in copied bundle if needed (sigstore path is inside signature, not payload)
        if isinstance(sig, dict) and sig.get("signature_scheme") == "cosign-oidc-bundle-v0.3":
            sig["cosign_bundle_path"] = dest_sigstore.name

    copied_repl_sigstore: str | None = None
    repl = raw.get(ev.REPLICATION_BUNDLE_FIELD)
    if isinstance(repl, dict):
        repl_sig = repl.get("signature")
        if (
            isinstance(repl_sig, dict)
            and repl_sig.get("signature_scheme") == "cosign-oidc-bundle-v0.3"
            and isinstance(repl_sig.get("cosign_bundle_path"), str)
            and repl_sig["cosign_bundle_path"].strip()
        ):
            repl_rel = repl_sig["cosign_bundle_path"]
            repl_src = (bundle_path.parent / repl_rel).resolve()
            if repl_src.is_file():
                repl_dest = (ledger_subdir / repl_rel).resolve()
                if repl_dest.is_relative_to(ledger_subdir.resolve()):
                    repl_dest.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(repl_src, repl_dest)
                    copied_repl_sigstore = repl_dest.relative_to(root).as_posix()

    dest_path.write_text(json.dumps(raw, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    # Re-verify in-place inside evidence/release-ledger/ (fail-closed rollback on any mismatch)
    in_place_check = ev.verify_evidence_file(dest_path)
    if not in_place_check["ok"]:
        dest_path.unlink(missing_ok=True)
        if copied_sigstore:
            (root / copied_sigstore).unlink(missing_ok=True)
        if copied_repl_sigstore:
            (root / copied_repl_sigstore).unlink(missing_ok=True)
        return {
            "ok": False,
            "ingested_path": None,
            "verification": in_place_check,
        }

    design_partners_updated = False
    if gate == "M4" and sync_design_partners:
        design_partners_updated = sync_design_partners_m4(root, raw)

    manifest_synced = False
    if sync_manifest:
        manifest = rg.build_release_gate_manifest(root)
        manifest_path = root / rg.MANIFEST_REL
        manifest_path.parent.mkdir(parents=True, exist_ok=True)
        manifest_path.write_text(rg.format_manifest_json(manifest), encoding="utf-8")
        if (root / rg.STATUS_MD_REL).is_file():
            rg.sync_status_md(root, manifest)
        manifest_synced = True

    return {
        "ok": True,
        "gate": gate,
        "schema": verify_result["schema"],
        "ingested_path": dest_path.relative_to(root).as_posix(),
        "sigstore_bundle_path": copied_sigstore,
        "design_partners_updated": design_partners_updated,
        "manifest_synced": manifest_synced,
        "verification": in_place_check,
    }


def _add_signature_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--signature-scheme",
        choices=("cosign-oidc-bundle-v0.3", "ed25519-detached-v1"),
        default="cosign-oidc-bundle-v0.3",
    )
    parser.add_argument("--signer-identity", required=True)
    parser.add_argument("--oidc-issuer", default="https://token.actions.githubusercontent.com")
    parser.add_argument("--certificate-identity", default="")
    parser.add_argument("--cosign-bundle-path", default=None)
    parser.add_argument("--public-key-id", default=None)
    parser.add_argument("--signature-hex", default=None)
    parser.add_argument("--signed-at-utc", default=None)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_ingest = sub.add_parser(
        "ingest-bundle",
        help="Verify and ingest a signed evidence bundle into evidence/release-ledger/.",
    )
    p_ingest.add_argument("--bundle", type=Path, required=True)
    p_ingest.add_argument("--sigstore-bundle", type=Path, default=None)
    p_ingest.add_argument("--target-filename", default=None)
    p_ingest.add_argument("--root", type=Path, default=ROOT)
    p_ingest.add_argument("--sync-design-partners", action="store_true")
    p_ingest.add_argument("--no-sync-manifest", action="store_true")
    p_ingest.add_argument("--json", action="store_true")

    p_m1 = sub.add_parser(
        "build-m1", help="Validate a Gate 0 report and emit an arkhe-evidence-m1-audit/v1 bundle."
    )
    p_m1.add_argument("--report", type=Path, required=True)
    p_m1.add_argument("--results-md", type=Path, default=None)
    p_m1.add_argument("--prereg-manifest-ref", type=Path, default=None)
    p_m1.add_argument("--trusted-base-manifest", type=Path, default=None)
    p_m1.add_argument("--root", type=Path, default=ROOT)
    p_m1.add_argument("--out", type=Path, required=True)
    _add_signature_args(p_m1)

    p_m4 = sub.add_parser(
        "build-m4",
        help="Emit an arkhe-evidence-m4-payment/v1 bundle with TCB manifest and prereg ref.",
    )
    p_m4.add_argument("--invoice-id", required=True)
    p_m4.add_argument("--payer-organization", required=True)
    p_m4.add_argument("--payment-reference", required=True)
    p_m4.add_argument("--settlement-adapter", required=True)
    p_m4.add_argument("--settled-at-utc", required=True)
    p_m4.add_argument("--production-receipt-id", required=True)
    p_m4.add_argument("--trust-root-purpose", required=True)
    p_m4.add_argument("--witness", required=True)
    p_m4.add_argument("--prereg-manifest-ref", type=Path, required=True)
    p_m4.add_argument("--trusted-base-manifest", type=Path, required=True)
    p_m4.add_argument("--out", type=Path, required=True)
    _add_signature_args(p_m4)

    p_sf = sub.add_parser(
        "build-salesforce",
        help="Emit an arkhe-evidence-salesforce-sandbox/v1 bundle from validation.json.",
    )
    p_sf.add_argument("--validation-json", type=Path, required=True)
    p_sf.add_argument("--commit-sha", required=True)
    p_sf.add_argument("--ci-run-id", required=True)
    p_sf.add_argument("--out", type=Path, required=True)
    _add_signature_args(p_sf)

    p_win = sub.add_parser(
        "build-windows", help="Emit an arkhe-evidence-windows-release/v1 bundle."
    )
    p_win.add_argument("--release-tag", required=True)
    p_win.add_argument("--version", required=True)
    p_win.add_argument("--commit-sha", required=True)
    p_win.add_argument("--ci-run-id", required=True)
    p_win.add_argument(
        "--signing-provider", choices=("azure-trusted-signing", "digicert-keylocker"), required=True
    )
    p_win.add_argument("--sha256sums", type=Path, required=True)
    p_win.add_argument("--authenticode-verified", action="store_true")
    p_win.add_argument("--cosign-attestation-verified", action="store_true")
    p_win.add_argument("--out", type=Path, required=True)
    _add_signature_args(p_win)

    p_pod = sub.add_parser(
        "build-podman",
        help="Emit an arkhe-evidence-podman-containment/v1 bundle from 22-vector report.",
    )
    p_pod.add_argument("--report-json", type=Path, required=True)
    p_pod.add_argument("--release-tag", required=True)
    p_pod.add_argument("--commit-sha", required=True)
    p_pod.add_argument("--ci-run-id", required=True)
    p_pod.add_argument("--runner-os", required=True)
    p_pod.add_argument("--podman-version", required=True)
    p_pod.add_argument("--oci-runtime", default="crun")
    p_pod.add_argument("--out", type=Path, required=True)
    _add_signature_args(p_pod)

    p_onprem = sub.add_parser(
        "build-onprem-staging", help="Emit an ephemeral_staging on-prem rehearsal bundle."
    )
    p_onprem.add_argument("--rehearsals-json", type=Path, required=True)
    p_onprem.add_argument("--target-commit-sha", required=True)
    p_onprem.add_argument("--target-host-id", required=True)
    p_onprem.add_argument("--out", type=Path, required=True)
    _add_signature_args(p_onprem)

    args = parser.parse_args(argv)

    if args.command == "ingest-bundle":
        result = ingest_verified_bundle(
            args.bundle.resolve(),
            root=args.root.resolve(),
            sigstore_bundle_path=args.sigstore_bundle.resolve() if args.sigstore_bundle else None,
            target_filename=args.target_filename,
            sync_design_partners=args.sync_design_partners,
            sync_manifest=not args.no_sync_manifest,
        )
        if args.json:
            print(json.dumps(result, indent=2, ensure_ascii=False))
        else:
            if result["ok"]:
                print(f"PASS: Ingested {result['gate']} bundle -> {result['ingested_path']}")
            else:
                codes = ", ".join(result["verification"].get("error_codes", []))
                print(f"FAIL: Evidence intake rejected ({codes})", file=sys.stderr)
        return 0 if result["ok"] else 1

    if args.command == "build-m1":
        prereg_ref = (
            loads_strict_json_object(
                args.prereg_manifest_ref.read_text(encoding="utf-8"),
                context=str(args.prereg_manifest_ref),
            )
            if args.prereg_manifest_ref
            else None
        )
        tcb_manifest = (
            loads_strict_json_object(
                args.trusted_base_manifest.read_text(encoding="utf-8"),
                context=str(args.trusted_base_manifest),
            )
            if args.trusted_base_manifest
            else None
        )
        bundle, _ = build_m1_bundle_from_report(
            args.report.resolve(),
            root=args.root.resolve(),
            results_md=args.results_md.resolve() if args.results_md else None,
            signature_scheme=args.signature_scheme,
            signer_identity=args.signer_identity,
            oidc_issuer=args.oidc_issuer,
            certificate_identity=args.certificate_identity,
            cosign_bundle_path=args.cosign_bundle_path,
            public_key_id=args.public_key_id,
            signature_hex=args.signature_hex,
            signed_at_utc=args.signed_at_utc,
            prereg_manifest_ref=prereg_ref,
            trusted_base_manifest=tcb_manifest,
        )
    elif args.command == "build-m4":
        prereg_ref = loads_strict_json_object(
            args.prereg_manifest_ref.read_text(encoding="utf-8"),
            context=str(args.prereg_manifest_ref),
        )
        tcb_manifest = loads_strict_json_object(
            args.trusted_base_manifest.read_text(encoding="utf-8"),
            context=str(args.trusted_base_manifest),
        )
        bundle = build_m4_bundle(
            invoice_id=args.invoice_id,
            payer_organization=args.payer_organization,
            payment_reference=args.payment_reference,
            settlement_adapter=args.settlement_adapter,
            settled_at_utc=args.settled_at_utc,
            production_receipt_id=args.production_receipt_id,
            trust_root_purpose=args.trust_root_purpose,
            witness=args.witness,
            prereg_manifest_ref=prereg_ref,
            trusted_base_manifest=tcb_manifest,
            signature_scheme=args.signature_scheme,
            signer_identity=args.signer_identity,
            oidc_issuer=args.oidc_issuer,
            certificate_identity=args.certificate_identity,
            cosign_bundle_path=args.cosign_bundle_path,
            public_key_id=args.public_key_id,
            signature_hex=args.signature_hex,
            signed_at_utc=args.signed_at_utc,
        )
    elif args.command == "build-salesforce":
        bundle = build_salesforce_bundle_from_validation(
            args.validation_json.resolve(),
            commit_sha=args.commit_sha,
            ci_run_id=args.ci_run_id,
            signer_identity=args.signer_identity,
            oidc_issuer=args.oidc_issuer,
            certificate_identity=args.certificate_identity,
            cosign_bundle_path=args.cosign_bundle_path,
            signed_at_utc=args.signed_at_utc,
        )
    elif args.command == "build-windows":
        bundle = build_windows_bundle(
            release_tag=args.release_tag,
            version=args.version,
            commit_sha=args.commit_sha,
            ci_run_id=args.ci_run_id,
            signing_provider=args.signing_provider,
            sha256sums_path=args.sha256sums.resolve(),
            authenticode_verified=args.authenticode_verified,
            cosign_attestation_verified=args.cosign_attestation_verified,
            signer_identity=args.signer_identity,
            oidc_issuer=args.oidc_issuer,
            certificate_identity=args.certificate_identity,
            cosign_bundle_path=args.cosign_bundle_path,
            signed_at_utc=args.signed_at_utc,
        )
    elif args.command == "build-podman":
        bundle = build_podman_bundle_from_report(
            args.report_json.resolve(),
            release_tag=args.release_tag,
            commit_sha=args.commit_sha,
            ci_run_id=args.ci_run_id,
            runner_os=args.runner_os,
            podman_version=args.podman_version,
            oci_runtime=args.oci_runtime,
            signer_identity=args.signer_identity,
            oidc_issuer=args.oidc_issuer,
            certificate_identity=args.certificate_identity,
            cosign_bundle_path=args.cosign_bundle_path,
            signed_at_utc=args.signed_at_utc,
        )
    elif args.command == "build-onprem-staging":
        bundle = build_onprem_staging_bundle(
            args.rehearsals_json.resolve(),
            target_commit_sha=args.target_commit_sha,
            target_host_id=args.target_host_id,
            signer_identity=args.signer_identity,
            oidc_issuer=args.oidc_issuer,
            certificate_identity=args.certificate_identity,
            cosign_bundle_path=args.cosign_bundle_path,
            signed_at_utc=args.signed_at_utc,
        )
    else:
        parser.error(f"Unknown command: {args.command}")
        return 2

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(bundle, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    check = ev.verify_evidence_file(args.out.resolve())
    if not check["ok"]:
        args.out.unlink(missing_ok=True)
        print(
            f"FAIL: Built bundle failed offline verification ({', '.join(check['error_codes'])})",
            file=sys.stderr,
        )
        for err in check["errors"]:
            print(f"  - [{err['code']}] {err['field']}: {err['message']}", file=sys.stderr)
        return 1
    print(f"PASS: Built and verified {check['schema']} -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
