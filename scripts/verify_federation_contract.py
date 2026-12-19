#!/usr/bin/env python3
"""Verify canonical Protobuf contract parity and federation invariants across arkhe and arkhe-chain."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

CANONICAL_CHAIN_REPO_URL = "https://github.com/rafael-arkhe/arkhe-chain"
CANONICAL_PROTO_CRATE_RELPATH = "integration/arkhe-federation-proto"
DEFAULT_MIN_CANONICAL_PROTO_SHA = "99f5102a51da721f136adef7b4166fd79172885d"
HEX_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")


@dataclass(frozen=True)
class FederationProtoConsumer:
    """Consumidor esperado do crate `arkhe-federation-proto` em um repositório satélite."""

    repo: str
    manifest_relpath: str

    @property
    def label(self) -> str:
        return f"{self.repo}/{self.manifest_relpath}"


DEFAULT_FEDERATION_PROTO_CONSUMERS: tuple[FederationProtoConsumer, ...] = (
    FederationProtoConsumer(
        repo="arkhe",
        manifest_relpath="safe-core-monorepo/crates/arkhe-federation-services/Cargo.toml",
    ),
    FederationProtoConsumer(
        repo="quadratic-agi",
        manifest_relpath="arkhe/crates/integration-tests/Cargo.toml",
    ),
    FederationProtoConsumer(
        repo="quadratic-agi",
        manifest_relpath="arkhe-jules/crates/arkhe-jules-daemon/Cargo.toml",
    ),
)


def resolve_canonical_proto_sha(
    chain_dir: Path,
    fallback_sha: str = DEFAULT_MIN_CANONICAL_PROTO_SHA,
) -> str:
    """Resolve o commit canônico mais recente de `integration/arkhe-federation-proto` em `arkhe-chain`."""
    try:
        proc = subprocess.run(
            [
                "git",
                "-C",
                str(chain_dir),
                "log",
                "-n",
                "1",
                "--format=%H",
                "--",
                CANONICAL_PROTO_CRATE_RELPATH,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return fallback_sha.lower()

    if proc.returncode == 0:
        candidate = proc.stdout.strip().lower()
        if HEX_SHA_RE.match(candidate):
            return candidate
    return fallback_sha.lower()


@dataclass(frozen=True)
class FederationProtoPinPolicy:
    """Contrato de política para convergência cross-repo de pins de `arkhe-federation-proto`."""

    expected_repo_url: str = CANONICAL_CHAIN_REPO_URL
    min_canonical_sha: str = DEFAULT_MIN_CANONICAL_PROTO_SHA
    consumers: tuple[FederationProtoConsumer, ...] = DEFAULT_FEDERATION_PROTO_CONSUMERS

    def __post_init__(self) -> None:
        if not HEX_SHA_RE.match(self.min_canonical_sha):
            raise ValueError(
                f"invalid min_canonical_sha in FederationProtoPinPolicy: {self.min_canonical_sha!r}"
            )
        if not self.consumers:
            raise ValueError("FederationProtoPinPolicy requires at least one expected consumer")

    @classmethod
    def for_chain_repo(
        cls,
        chain_dir: Path,
        *,
        min_canonical_sha: str | None = None,
        consumers: tuple[FederationProtoConsumer, ...] = DEFAULT_FEDERATION_PROTO_CONSUMERS,
    ) -> FederationProtoPinPolicy:
        resolved_sha = (
            min_canonical_sha.strip().lower()
            if min_canonical_sha is not None
            else resolve_canonical_proto_sha(chain_dir)
        )
        return cls(
            expected_repo_url=CANONICAL_CHAIN_REPO_URL,
            min_canonical_sha=resolved_sha,
            consumers=consumers,
        )

    def consumers_for_repo(self, repo: str) -> tuple[FederationProtoConsumer, ...]:
        return tuple(consumer for consumer in self.consumers if consumer.repo == repo)


REQUIRED_MESSAGES = [
    "message AcalEpistemicAttestation",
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
        errors.append(
            f"duplicate federation.proto found in arkhe (must live only in arkhe-chain): {dup}"
        )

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
            errors.append(f"arkhe-federation-proto dependency missing from {arkhe_services_cargo}")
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
