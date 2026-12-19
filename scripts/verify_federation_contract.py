#!/usr/bin/env python3
"""Verify canonical Protobuf contract parity and federation invariants across arkhe and arkhe-chain."""

import hashlib
import json
import sys
from pathlib import Path

REQUIRED_MESSAGES = [
    "message AcalEpistemicAttestation",
    "message WorkloadIdentityBinding",
    "message CommitCertificate",
    "message AuthorityToken",
    "message WorkIntent",
    "message CognitiveProposal",
    "message FormalVerdict",
    "message EvidenceEnvelope",
    "message ExecutionReceipt",
    "message RegionalHubIdentity",
    "message CrossValidationAttestation",
    "message CoherenceReport",
    "message NetworkQuarantineOrder",
    "message QuarantineAck",
    "message CorrelatedAuditRecord",
    "message EffectVector",
    "message EmergentInvariantVerdict",
]

REQUIRED_ACAL_ATTESTATION_FIELDS = [
    "string tau_label = 1;",
    "string provenance = 2;",
    "bool ablation_integrity_ok = 3;",
    "uint64 calibration_error_e6 = 4;",
    "bytes attestation_digest = 5;",
]

REQUIRED_WORKLOAD_IDENTITY_FIELDS = [
    "string workload_id = 1;",
    "bytes binary_sha256 = 2;",
    "bytes trusted_base_manifest_digest = 3;",
    "string compiler_version = 4;",
]

REQUIRED_SERVICES = [
    "service CognitionService",
    "service FormalVerificationService",
    "service EvidenceAnchorService",
    "service RuntimeOrchestrationService",
    "service FederationQuarantineService",
]


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    if len(sys.argv) != 3:
        print("Usage: verify_federation_contract.py <arkhe_repo_dir> <arkhe_chain_repo_dir>")
        return 2

    arkhe_dir = Path(sys.argv[1]).resolve()
    chain_dir = Path(sys.argv[2]).resolve()

    chain_proto = (
        chain_dir / "integration/arkhe-federation-proto/proto/arkhe/federation/v1/federation.proto"
    )
    arkhe_services_cargo = (
        arkhe_dir / "safe-core-monorepo/crates/arkhe-federation-services/Cargo.toml"
    )

    errors: list[str] = []
    if not chain_proto.is_file():
        errors.append(f"missing canonical arkhe-chain proto: {chain_proto}")

    # Post-arkhe#553: ensure no duplicate federation.proto exists inside arkhe.
    duplicate_protos = list((arkhe_dir / "safe-core-monorepo").rglob("federation.proto"))
    for dup in duplicate_protos:
        errors.append(f"duplicate federation.proto found in arkhe (must live only in arkhe-chain): {dup}")

    # Verify arkhe-federation-services/Cargo.toml pins arkhe-federation-proto to rafael-arkhe/arkhe-chain.
    if not arkhe_services_cargo.is_file():
        errors.append(f"missing arkhe-federation-services Cargo.toml: {arkhe_services_cargo}")
    else:
        cargo_text = arkhe_services_cargo.read_text(encoding="utf-8")
        proto_dep_lines = [
            line.strip()
            for line in cargo_text.splitlines()
            if line.strip().startswith("arkhe-federation-proto")
        ]
        if not proto_dep_lines:
            errors.append(
                f"arkhe-federation-proto dependency missing from {arkhe_services_cargo}"
            )
        else:
            dep_line = proto_dep_lines[0]
            if "https://github.com/rafael-arkhe/arkhe-chain" not in dep_line:
                errors.append(
                    f"arkhe-federation-proto must point to rafael-arkhe/arkhe-chain in {arkhe_services_cargo}: {dep_line}"
                )
            if "rev =" not in dep_line and "rev=" not in dep_line:
                errors.append(
                    f"arkhe-federation-proto must pin an explicit git rev in {arkhe_services_cargo}: {dep_line}"
                )

    if chain_proto.is_file():
        content = chain_proto.read_text(encoding="utf-8")
        for msg in REQUIRED_MESSAGES:
            if msg not in content:
                errors.append(f"missing required canonical message '{msg}' in federation.proto")
        for field in REQUIRED_ACAL_ATTESTATION_FIELDS:
            if field not in content:
                errors.append(
                    f"missing required AcalEpistemicAttestation field '{field}' in federation.proto"
                )
        if content.count("AcalEpistemicAttestation acal_attestation =") < 3:
            errors.append(
                "AcalEpistemicAttestation acal_attestation must be embedded in AuthorityToken, CoherenceReport, and CorrelatedAuditRecord"
            )
        for field in REQUIRED_WORKLOAD_IDENTITY_FIELDS:
            if field not in content:
                errors.append(
                    f"missing required WorkloadIdentityBinding field '{field}' in federation.proto"
                )
        if content.count("WorkloadIdentityBinding workload_identity =") < 2:
            errors.append(
                "WorkloadIdentityBinding workload_identity must be embedded in CommitCertificate and CrossValidationAttestation"
            )
        for svc in REQUIRED_SERVICES:
            if svc not in content:
                errors.append(f"missing required canonical service '{svc}' in federation.proto")

    # Verify broken runtime-reference package has been removed from arkhe.
    orphan_pkg = arkhe_dir / "verification/arkhe-proof-release/runtime-reference"
    if orphan_pkg.exists():
        errors.append(f"broken orphan package still exists: {orphan_pkg}")

    # Verify source-manifest.json is valid JSON and no longer lists runtime-reference.
    manifest_path = arkhe_dir / "verification/arkhe-proof-release/source-manifest.json"
    if manifest_path.is_file():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            for entry in manifest.get("files", []):
                if str(entry.get("path", "")).startswith("runtime-reference/"):
                    errors.append(
                        f"stale runtime-reference entry in source-manifest.json: {entry['path']}"
                    )
        except Exception as exc:
            errors.append(f"invalid source-manifest.json: {exc}")

    # Verify Docker Compose manifest exists.
    compose_path = chain_dir / "deploy/federation/docker-compose.yml"
    if not compose_path.is_file():
        errors.append(f"missing Docker Compose manifest: {compose_path}")

    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1

    print(
        json.dumps(
            {
                "status": "ok",
                "proto_sha256": sha256_file(chain_proto),
                "required_messages": len(REQUIRED_MESSAGES),
                "required_services": len(REQUIRED_SERVICES),
                "duplicate_arkhe_protos": 0,
                "orphan_runtime_reference_removed": True,
                "compose_manifest": str(compose_path),
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
