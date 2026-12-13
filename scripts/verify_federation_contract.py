#!/usr/bin/env python3
"""Verify canonical Protobuf contract parity and federation invariants across arkhe and arkhe-chain."""

import hashlib
import json
import sys
from pathlib import Path

REQUIRED_MESSAGES = [
    "message WorkIntent",
    "message CognitiveProposal",
    "message FormalVerdict",
    "message EvidenceEnvelope",
    "message ExecutionReceipt",
]


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    if len(sys.argv) != 3:
        print("Usage: verify_federation_contract.py <arkhe_repo_dir> <arkhe_chain_repo_dir>")
        return 2

    arkhe_dir = Path(sys.argv[1]).resolve()
    chain_dir = Path(sys.argv[2]).resolve()

    arkhe_proto = (
        arkhe_dir
        / "safe-core-monorepo/crates/arkhe-federation-proto/proto/arkhe/federation/v1/federation.proto"
    )
    chain_proto = (
        chain_dir / "integration/arkhe-federation-proto/proto/arkhe/federation/v1/federation.proto"
    )

    errors: list[str] = []
    if not arkhe_proto.is_file():
        errors.append(f"missing arkhe proto: {arkhe_proto}")
    if not chain_proto.is_file():
        errors.append(f"missing arkhe-chain proto: {chain_proto}")

    if not errors:
        h_arkhe = sha256_file(arkhe_proto)
        h_chain = sha256_file(chain_proto)
        if h_arkhe != h_chain:
            errors.append(f"proto SHA-256 mismatch: arkhe={h_arkhe} vs arkhe-chain={h_chain}")
        content = arkhe_proto.read_text(encoding="utf-8")
        for msg in REQUIRED_MESSAGES:
            if msg not in content:
                errors.append(f"missing required canonical message '{msg}' in federation.proto")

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
                "proto_sha256": sha256_file(arkhe_proto),
                "required_messages": len(REQUIRED_MESSAGES),
                "orphan_runtime_reference_removed": True,
                "compose_manifest": str(compose_path),
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
