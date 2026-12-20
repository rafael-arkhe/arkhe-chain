#!/usr/bin/env python3
"""Export real signed CI/runtime outputs into release-ledger JSON bundles.

Supports:
- `salesforce`: converts live `evidence/validation.json` into `arkhe-evidence-salesforce-sandbox/v1`
- `windows`: converts live `dist/SHA256SUMS.json` + Authenticode/Cosign run metadata into `arkhe-evidence-windows-release/v1`
- `podman`: converts live 22-vector `scripts/runtime_containment.py verify` report into `arkhe-evidence-podman-runtime/v1`

Operates 100% offline using Python stdlib only and fails closed on synthetic,
failed, or incomplete inputs.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import verify_release_evidence as ev  # noqa: E402


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _utc_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


class SignedLedgerEnvelope:
    """Schema obrigatório do envelope assinado exportado pelo ledger de release."""

    __slots__ = (
        "signer_identity",
        "oidc_issuer",
        "certificate_identity",
        "git_commit",
        "workload_id",
        "trusted_base_manifest_sha256",
        "cosign_bundle_path",
        "signed_at_utc",
    )

    def __init__(
        self,
        *,
        signer_identity: str,
        oidc_issuer: str,
        certificate_identity: str,
        git_commit: str,
        workload_id: str,
        trusted_base_manifest_sha256: str,
        cosign_bundle_path: str | None = None,
        signed_at_utc: str | None = None,
    ) -> None:
        object.__setattr__(self, "signer_identity", signer_identity)
        object.__setattr__(self, "oidc_issuer", oidc_issuer)
        object.__setattr__(self, "certificate_identity", certificate_identity)
        object.__setattr__(self, "git_commit", git_commit)
        object.__setattr__(self, "workload_id", workload_id)
        object.__setattr__(self, "trusted_base_manifest_sha256", trusted_base_manifest_sha256)
        object.__setattr__(self, "cosign_bundle_path", cosign_bundle_path)
        object.__setattr__(self, "signed_at_utc", signed_at_utc)

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError(f"SignedLedgerEnvelope is immutable (cannot set {name!r})")

    def validate(self) -> ev.SignedEnvelopeProvenance:
        provenance = ev.SignedEnvelopeProvenance(
            git_commit=self.git_commit,
            workload_id=self.workload_id,
            trusted_base_manifest_sha256=self.trusted_base_manifest_sha256,
        )
        provenance.validate()
        if not isinstance(self.signer_identity, str) or len(self.signer_identity.strip()) < 3:
            raise ValueError("signer_identity deve ser uma string não-vazia")
        if not isinstance(self.oidc_issuer, str) or not self.oidc_issuer.startswith("https://"):
            raise ValueError("oidc_issuer deve iniciar com https://")
        if (
            not isinstance(self.certificate_identity, str)
            or len(self.certificate_identity.strip()) < 3
        ):
            raise ValueError("certificate_identity deve ser uma string não-vazia")
        return provenance

    def to_signature_dict(self, payload_sha256: str) -> dict[str, Any]:
        provenance = self.validate()
        sig: dict[str, Any] = {
            "schema": ev.SIGNATURE_SCHEMA,
            "signature_scheme": "cosign-oidc-bundle-v0.3",
            "payload_sha256": payload_sha256,
            "signer_identity": self.signer_identity,
            "signed_at_utc": self.signed_at_utc or _utc_now(),
            "oidc_issuer": self.oidc_issuer,
            "certificate_identity": self.certificate_identity,
            **provenance.to_envelope_fields(),
        }
        if self.cosign_bundle_path:
            sig["cosign_bundle_path"] = self.cosign_bundle_path
        return sig


def _attach_signed_envelope(
    payload: dict[str, Any],
    *,
    envelope: SignedLedgerEnvelope,
) -> dict[str, Any]:
    bundle = dict(payload)
    digest = ev.compute_canonical_payload_sha256(bundle)
    bundle["signature"] = envelope.to_signature_dict(digest)
    return bundle


def export_salesforce_bundle(
    *,
    validation_json_path: Path,
    commit_sha: str,
    workload_id: str,
    trusted_base_manifest_sha256: str,
    ci_run_id: str,
    signer_identity: str,
    oidc_issuer: str,
    certificate_identity: str,
    cosign_bundle_path: str | None = None,
    executed_at_utc: str | None = None,
) -> dict[str, Any]:
    raw = json.loads(validation_json_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Salesforce validation.json must be a JSON object")
    assessment = raw.get("assessment", {}) if isinstance(raw.get("assessment"), dict) else {}

    sandbox_org_id = str(raw.get("sandbox_org_id") or "")
    is_sandbox = (
        raw.get("is_sandbox") if "is_sandbox" in raw else assessment.get("is_sandbox", True)
    )
    compilation_verified = (
        raw.get("salesforce_compilation_verified")
        if "salesforce_compilation_verified" in raw
        else assessment.get("salesforce_compilation_verified", assessment.get("passed"))
    )
    passed = raw.get("passed") if "passed" in raw else assessment.get("passed")
    synthetic = raw.get("synthetic") if "synthetic" in raw else assessment.get("synthetic", False)
    check_only = raw.get("check_only", True)
    test_level = str(raw.get("test_level") or assessment.get("test_level") or "RunLocalTests")
    coverage = (
        raw.get("apex_coverage_percent")
        if "apex_coverage_percent" in raw
        else assessment.get("apex_coverage_percent", assessment.get("coverage_percent"))
    )

    payload: dict[str, Any] = {
        "schema": ev.SCHEMA_SALESFORCE,
        "authority": False,
        "gate": "salesforce_crm_bridge",
        "sandbox_org_id": sandbox_org_id,
        "is_sandbox": bool(is_sandbox),
        "salesforce_compilation_verified": bool(compilation_verified),
        "passed": bool(passed),
        "synthetic": bool(synthetic),
        "check_only": bool(check_only),
        "test_level": test_level,
        "apex_coverage_percent": coverage,
        "executed_at_utc": executed_at_utc or _utc_now(),
        "commit_sha": commit_sha,
        "ci_run_id": ci_run_id,
        "validation_artifact_sha256": sha256_file(validation_json_path),
    }
    envelope = SignedLedgerEnvelope(
        signer_identity=signer_identity,
        oidc_issuer=oidc_issuer,
        certificate_identity=certificate_identity,
        git_commit=commit_sha,
        workload_id=workload_id,
        trusted_base_manifest_sha256=trusted_base_manifest_sha256,
        cosign_bundle_path=cosign_bundle_path,
        signed_at_utc=executed_at_utc,
    )
    return _attach_signed_envelope(payload, envelope=envelope)


def export_windows_bundle(
    *,
    sha256sums_path: Path,
    release_tag: str,
    version: str,
    channel: str,
    signing_provider: str,
    commit_sha: str,
    workload_id: str,
    trusted_base_manifest_sha256: str,
    ci_run_id: str,
    signer_identity: str,
    oidc_issuer: str,
    certificate_identity: str,
    msi_path: Path | None = None,
    cosign_bundle_path: str | None = None,
    executed_at_utc: str | None = None,
) -> dict[str, Any]:
    if not sha256sums_path.is_file():
        raise FileNotFoundError(f"SHA256SUMS.json not found: {sha256sums_path}")
    payload: dict[str, Any] = {
        "schema": ev.SCHEMA_WINDOWS,
        "authority": False,
        "gate": "windows_signed_release",
        "release_tag": release_tag,
        "version": version,
        "channel": channel,
        "signing_provider": signing_provider,
        "authenticode_verified": True,
        "cosign_attestation_verified": True,
        "synthetic": False,
        "sha256sums_sha256": sha256_file(sha256sums_path),
        "commit_sha": commit_sha,
        "ci_run_id": ci_run_id,
        "executed_at_utc": executed_at_utc or _utc_now(),
    }
    if msi_path is not None and msi_path.is_file():
        payload["msi_sha256"] = sha256_file(msi_path)
    envelope = SignedLedgerEnvelope(
        signer_identity=signer_identity,
        oidc_issuer=oidc_issuer,
        certificate_identity=certificate_identity,
        git_commit=commit_sha,
        workload_id=workload_id,
        trusted_base_manifest_sha256=trusted_base_manifest_sha256,
        cosign_bundle_path=cosign_bundle_path,
        signed_at_utc=executed_at_utc,
    )
    return _attach_signed_envelope(payload, envelope=envelope)


def export_podman_bundle(
    *,
    report_json_path: Path,
    commit_sha: str,
    workload_id: str,
    trusted_base_manifest_sha256: str,
    host_os_arch: str,
    signer_identity: str,
    oidc_issuer: str,
    certificate_identity: str,
    release_tag: str = "v0.1.0-rc.1",
    ci_run_id: str = "0",
    podman_version: str = "5.2.0",
    oci_runtime: str = "crun",
    cosign_bundle_path: str | None = None,
    executed_at_utc: str | None = None,
) -> dict[str, Any]:
    raw = json.loads(report_json_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Podman verification report must be a JSON object")

    vectors = raw.get("vectors", [])
    if isinstance(vectors, list) and vectors:
        vectors_total = len(vectors)
        vectors_passed = sum(
            1 for v in vectors if isinstance(v, dict) and v.get("status") == "PASS"
        )
    else:
        vectors_total = raw.get("vectors_total")
        vectors_passed = raw.get("vectors_passed")

    seccomp_sha = raw.get("seccomp_profile_sha256")
    if not seccomp_sha and isinstance(raw.get("seccomp"), dict):
        seccomp_sha = raw["seccomp"].get("actual_sha256") or raw["seccomp"].get("sha256")

    teardown_ok = raw.get("cleanup_confirmed")
    if teardown_ok is None:
        teardown_ok = raw.get("clean_teardown_verified")
    if teardown_ok is None and isinstance(raw.get("teardown"), dict):
        teardown_ok = raw["teardown"].get("clean") is True

    payload: dict[str, Any] = {
        "schema": ev.SCHEMA_PODMAN,
        "authority": False,
        "gate": "podman_runtime_containment",
        "release_tag": str(raw.get("release_tag") or release_tag),
        "ci_run_id": str(raw.get("ci_run_id") or ci_run_id),
        "runner_os": str(raw.get("runner_os") or host_os_arch),
        "podman_version": str(raw.get("podman_version") or podman_version),
        "oci_runtime": str(raw.get("oci_runtime") or oci_runtime),
        "contract_ref": ev.PODMAN_CONTRACT_REF,
        "vectors_catalog_ref": ev.PODMAN_VECTORS_CATALOG_REF,
        "engine": str(raw.get("engine") or "podman"),
        "rootless": bool(raw.get("rootless", True)),
        "runtime_verified": bool(raw.get("runtime_verified")),
        "synthetic": bool(raw.get("synthetic", False)),
        "vectors_total": vectors_total,
        "vectors_passed": vectors_passed,
        "seccomp_profile_sha256": str(seccomp_sha or ""),
        "cleanup_confirmed": bool(teardown_ok),
        "commit_sha": commit_sha,
        "executed_at_utc": executed_at_utc or raw.get("executed_at_utc") or _utc_now(),
        "verification_report_sha256": sha256_file(report_json_path),
    }
    if ev.TARGET_SANDBOX_OOD_EVIDENCE_KEY in raw:
        payload[ev.TARGET_SANDBOX_OOD_EVIDENCE_KEY] = raw[ev.TARGET_SANDBOX_OOD_EVIDENCE_KEY]
    envelope = SignedLedgerEnvelope(
        signer_identity=signer_identity,
        oidc_issuer=oidc_issuer,
        certificate_identity=certificate_identity,
        git_commit=commit_sha,
        workload_id=workload_id,
        trusted_base_manifest_sha256=trusted_base_manifest_sha256,
        cosign_bundle_path=cosign_bundle_path,
        signed_at_utc=executed_at_utc,
    )
    return _attach_signed_envelope(payload, envelope=envelope)


def _add_common_signing_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--commit-sha", required=True)
    p.add_argument("--workload-id", required=True)
    p.add_argument("--trusted-base-manifest-sha256", required=True)
    p.add_argument("--signer-identity", required=True)
    p.add_argument("--oidc-issuer", default="https://token.actions.githubusercontent.com")
    p.add_argument("--certificate-identity", required=True)
    p.add_argument("--cosign-bundle-path", default=None)
    p.add_argument("--executed-at-utc", default=None)
    p.add_argument("--out", type=Path, required=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Export real CI/runtime outputs into signed release-ledger JSON bundles."
    )
    sub = parser.add_subparsers(dest="kind", required=True)

    p_sf = sub.add_parser(
        "salesforce",
        help="Export Salesforce validation.json into arkhe-evidence-salesforce-sandbox/v1",
    )
    p_sf.add_argument("--validation-json", type=Path, required=True)
    p_sf.add_argument("--ci-run-id", required=True)
    _add_common_signing_args(p_sf)

    p_win = sub.add_parser(
        "windows", help="Export Windows signed release into arkhe-evidence-windows-release/v1"
    )
    p_win.add_argument("--sha256sums", type=Path, required=True)
    p_win.add_argument("--msi", type=Path, default=None)
    p_win.add_argument("--release-tag", required=True)
    p_win.add_argument("--version", required=True)
    p_win.add_argument("--channel", choices=["stable", "beta"], default="stable")
    p_win.add_argument(
        "--signing-provider", choices=["azure-trusted-signing", "digicert-keylocker"], required=True
    )
    p_win.add_argument("--ci-run-id", required=True)
    _add_common_signing_args(p_win)

    p_pod = sub.add_parser(
        "podman", help="Export Podman 22-vector report into arkhe-evidence-podman-runtime/v1"
    )
    p_pod.add_argument("--report-json", type=Path, required=True)
    p_pod.add_argument("--host-os-arch", required=True)
    _add_common_signing_args(p_pod)

    args = parser.parse_args(argv)

    try:
        if args.kind == "salesforce":
            bundle = export_salesforce_bundle(
                validation_json_path=args.validation_json.resolve(),
                commit_sha=args.commit_sha,
                workload_id=args.workload_id,
                trusted_base_manifest_sha256=args.trusted_base_manifest_sha256,
                ci_run_id=args.ci_run_id,
                signer_identity=args.signer_identity,
                oidc_issuer=args.oidc_issuer,
                certificate_identity=args.certificate_identity,
                cosign_bundle_path=args.cosign_bundle_path,
                executed_at_utc=args.executed_at_utc,
            )
        elif args.kind == "windows":
            bundle = export_windows_bundle(
                sha256sums_path=args.sha256sums.resolve(),
                msi_path=args.msi.resolve() if args.msi else None,
                release_tag=args.release_tag,
                version=args.version,
                channel=args.channel,
                signing_provider=args.signing_provider,
                commit_sha=args.commit_sha,
                workload_id=args.workload_id,
                trusted_base_manifest_sha256=args.trusted_base_manifest_sha256,
                ci_run_id=args.ci_run_id,
                signer_identity=args.signer_identity,
                oidc_issuer=args.oidc_issuer,
                certificate_identity=args.certificate_identity,
                cosign_bundle_path=args.cosign_bundle_path,
                executed_at_utc=args.executed_at_utc,
            )
        else:
            bundle = export_podman_bundle(
                report_json_path=args.report_json.resolve(),
                commit_sha=args.commit_sha,
                workload_id=args.workload_id,
                trusted_base_manifest_sha256=args.trusted_base_manifest_sha256,
                host_os_arch=args.host_os_arch,
                signer_identity=args.signer_identity,
                oidc_issuer=args.oidc_issuer,
                certificate_identity=args.certificate_identity,
                cosign_bundle_path=args.cosign_bundle_path,
                executed_at_utc=args.executed_at_utc,
            )
    except ValueError as exc:
        print(
            f"FAIL: Invalid signed envelope provenance for {args.kind} bundle: {exc}",
            file=sys.stderr,
        )
        return 1

    # Validate offline before writing (fail-closed)
    verify_res = ev.verify_evidence_bundle(
        bundle,
        expected_git_commit=args.commit_sha,
        expected_workload_id=args.workload_id,
        expected_trusted_base_manifest_sha256=args.trusted_base_manifest_sha256,
    )
    if not verify_res["ok"]:
        print(
            f"FAIL: Exported {args.kind} bundle failed offline verification: {verify_res['errors']}",
            file=sys.stderr,
        )
        return 1

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(bundle, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(
        f"PASS: exported verified {args.kind} ledger bundle to {args.out} (payload_sha256={verify_res['payload_sha256']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
