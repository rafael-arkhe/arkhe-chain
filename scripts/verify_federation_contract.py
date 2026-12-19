#!/usr/bin/env python3
"""Verify canonical Protobuf contract parity and federation invariants across arkhe and arkhe-chain."""

import hashlib
import json
import re
import sys
from pathlib import Path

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

REQUIRED_OOD_HOLD_STATE_VARIANTS: dict[str, int] = {
    "OOD_HOLD_STATE_UNSPECIFIED": 0,
    "OOD_HOLD_STATE_NOMINAL": 1,
    "OOD_HOLD_STATE_OOD_HOLD": 2,
    "OOD_HOLD_STATE_QUARANTINED": 3,
}

REQUIRED_OOD_HOLD_STATE_MESSAGES: tuple[str, ...] = (
    "CoherenceReport",
    "NetworkQuarantineOrder",
    "QuarantineAck",
)

FORBIDDEN_FREE_TEXT_HOLD_FIELD_RE = re.compile(
    r"\bstring\s+(ood_hold_state|hold_state|health_status)\s*=\s*\d+\s*;"
)

REQUIRED_SERVICES = [
    "service CognitionService",
    "service FormalVerificationService",
    "service EvidenceAnchorService",
    "service RuntimeOrchestrationService",
    "service FederationQuarantineService",
]


def _strip_proto_line_comments(content: str) -> str:
    return "\n".join(line.split("//", 1)[0] for line in content.splitlines())


def validate_ood_hold_state_contract(
    proto_content: str,
    lib_rs_content: str | None = None,
) -> list[str]:
    """Valida em modo fail-closed a definição e propagação canônica de `enum OodHoldState`."""
    errors: list[str] = []
    stripped = _strip_proto_line_comments(proto_content)

    enum_matches = re.findall(r"\benum\s+OodHoldState\s*\{([^}]*)\}", stripped, flags=re.DOTALL)
    if not enum_matches:
        errors.append("missing required canonical enum 'enum OodHoldState' in federation.proto")
    elif len(enum_matches) > 1:
        errors.append("duplicate 'enum OodHoldState' definition in federation.proto")
    else:
        parsed_variants: dict[str, int] = {}
        for line in enum_matches[0].splitlines():
            line = line.strip()
            if not line:
                continue
            m = re.match(r"^([A-Z0-9_]+)\s*=\s*(\d+)\s*;$", line)
            if not m:
                errors.append(f"unrecognized entry in enum OodHoldState: '{line}'")
                continue
            name, tag_str = m.group(1), m.group(2)
            if name in parsed_variants:
                errors.append(f"duplicate variant '{name}' in enum OodHoldState")
            parsed_variants[name] = int(tag_str)

        for expected_name, expected_tag in REQUIRED_OOD_HOLD_STATE_VARIANTS.items():
            if expected_name not in parsed_variants:
                errors.append(
                    f"missing required OodHoldState variant '{expected_name} = {expected_tag};' in federation.proto"
                )
            elif parsed_variants[expected_name] != expected_tag:
                errors.append(
                    f"divergent OodHoldState variant tag for '{expected_name}': "
                    f"expected {expected_tag}, got {parsed_variants[expected_name]}"
                )
        for found_name in sorted(set(parsed_variants) - set(REQUIRED_OOD_HOLD_STATE_VARIANTS)):
            errors.append(f"unexpected divergent variant '{found_name}' in enum OodHoldState")

    for forbidden in FORBIDDEN_FREE_TEXT_HOLD_FIELD_RE.finditer(stripped):
        errors.append(
            f"free-text status field 'string {forbidden.group(1)}' is forbidden; "
            "use canonical 'OodHoldState ood_hold_state'"
        )

    for msg_name in REQUIRED_OOD_HOLD_STATE_MESSAGES:
        msg_match = re.search(
            rf"\bmessage\s+{re.escape(msg_name)}\s*\{{([^}}]*)\}}",
            stripped,
            flags=re.DOTALL,
        )
        if not msg_match:
            errors.append(
                f"missing required message '{msg_name}' for OodHoldState propagation in federation.proto"
            )
            continue
        if not re.search(r"\bOodHoldState\s+ood_hold_state\s*=\s*\d+\s*;", msg_match.group(1)):
            errors.append(
                f"message '{msg_name}' must embed typed field 'OodHoldState ood_hold_state' in federation.proto"
            )

    if lib_rs_content is not None:
        pb_start = re.search(r"pub\s+use\s+pb::\{", lib_rs_content)
        reexport_block = ""
        if pb_start is not None:
            depth = 1
            idx = pb_start.end()
            while idx < len(lib_rs_content) and depth > 0:
                ch = lib_rs_content[idx]
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                idx += 1
            if depth == 0:
                reexport_block = lib_rs_content[pb_start.end() : idx - 1]
        if not reexport_block or not re.search(r"\bOodHoldState\b", reexport_block):
            errors.append(
                "OodHoldState must be re-exported from pb in integration/arkhe-federation-proto/src/lib.rs"
            )

    return errors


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
    chain_proto_lib_rs = chain_dir / "integration/arkhe-federation-proto/src/lib.rs"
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
        lib_rs_content = (
            chain_proto_lib_rs.read_text(encoding="utf-8") if chain_proto_lib_rs.is_file() else None
        )
        errors.extend(validate_ood_hold_state_contract(content, lib_rs_content))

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
                "ood_hold_state_variants": len(REQUIRED_OOD_HOLD_STATE_VARIANTS),
                "ood_hold_state_messages": len(REQUIRED_OOD_HOLD_STATE_MESSAGES),
                "duplicate_arkhe_protos": 0,
                "orphan_runtime_reference_removed": True,
                "compose_manifest": str(compose_path),
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
