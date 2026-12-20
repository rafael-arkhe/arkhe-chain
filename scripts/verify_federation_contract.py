#!/usr/bin/env python3
"""Verify canonical Protobuf contract parity and federation invariants across arkhe and arkhe-chain."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tomllib
from collections.abc import Mapping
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


def _normalize_repo_url(url: str) -> str:
    normalized = url.strip().rstrip("/")
    if normalized.endswith(".git"):
        normalized = normalized[:-4]
    return normalized


def _is_git_repo(repo_dir: Path) -> bool:
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--is-inside-work-tree"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return False
    return proc.returncode == 0 and proc.stdout.strip() == "true"


def _git_rev_parse_commit(repo_dir: Path, rev: str) -> str | None:
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--verify", f"{rev}^{{commit}}"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return None
    if proc.returncode != 0:
        return None
    resolved = proc.stdout.strip().lower()
    return resolved if HEX_SHA_RE.match(resolved) else None


def _git_is_ancestor(repo_dir: Path, ancestor_sha: str, descendant_sha: str) -> bool:
    try:
        proc = subprocess.run(
            [
                "git",
                "-C",
                str(repo_dir),
                "merge-base",
                "--is-ancestor",
                ancestor_sha,
                descendant_sha,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return False
    return proc.returncode == 0


def _shas_equivalent_without_git(sha_a: str, sha_b: str) -> bool:
    a = sha_a.lower()
    b = sha_b.lower()
    if a == b:
        return True
    shorter, longer = (a, b) if len(a) <= len(b) else (b, a)
    return len(shorter) >= 7 and longer.startswith(shorter)


def extract_federation_proto_deps(cargo_toml: Path) -> list[tuple[str, object]]:
    """Extrai todas as declarações de `arkhe-federation-proto` em seções de dependências do Cargo.toml."""
    parsed = tomllib.loads(cargo_toml.read_text(encoding="utf-8"))
    found: list[tuple[str, object]] = []

    for section in ("dependencies", "dev-dependencies", "build-dependencies"):
        table = parsed.get(section)
        if isinstance(table, dict) and "arkhe-federation-proto" in table:
            found.append((section, table["arkhe-federation-proto"]))

    workspace = parsed.get("workspace")
    if isinstance(workspace, dict):
        ws_deps = workspace.get("dependencies")
        if isinstance(ws_deps, dict) and "arkhe-federation-proto" in ws_deps:
            found.append(("workspace.dependencies", ws_deps["arkhe-federation-proto"]))

    targets = parsed.get("target")
    if isinstance(targets, dict):
        for target_cfg, target_table in targets.items():
            if not isinstance(target_table, dict):
                continue
            for section in ("dependencies", "dev-dependencies", "build-dependencies"):
                deps = target_table.get(section)
                if isinstance(deps, dict) and "arkhe-federation-proto" in deps:
                    found.append((f"target.{target_cfg}.{section}", deps["arkhe-federation-proto"]))

    return found


def validate_federation_proto_pins(
    repo_dirs: Mapping[str, Path],
    policy: FederationProtoPinPolicy,
    chain_dir: Path,
) -> tuple[list[str], dict[str, str]]:
    """Valida convergência cross-repo e paridade de SHA canônico de `arkhe-federation-proto`."""
    errors: list[str] = []
    observed_pins: dict[str, str] = {}
    expected_url = _normalize_repo_url(policy.expected_repo_url)

    chain_is_git = _is_git_repo(chain_dir)
    canonical_full_sha = (
        _git_rev_parse_commit(chain_dir, policy.min_canonical_sha) if chain_is_git else None
    )
    canonical_sha = canonical_full_sha or policy.min_canonical_sha.lower()

    for consumer in policy.consumers:
        repo_root = repo_dirs.get(consumer.repo)
        if repo_root is None:
            continue

        manifest_path = repo_root / consumer.manifest_relpath
        if not manifest_path.is_file():
            errors.append(f"missing {consumer.label} Cargo.toml: {manifest_path}")
            continue

        try:
            deps = extract_federation_proto_deps(manifest_path)
        except Exception as exc:
            errors.append(f"invalid TOML in {consumer.label} ({manifest_path}): {exc}")
            continue

        if not deps:
            errors.append(
                f"arkhe-federation-proto dependency missing from {consumer.label} ({manifest_path})"
            )
            continue

        for section, spec in deps:
            dep_id = f"{consumer.label}[{section}]"
            if not isinstance(spec, dict):
                errors.append(
                    f"arkhe-federation-proto must be an inline/table git dependency in {dep_id}: {spec!r}"
                )
                continue

            git_url = spec.get("git")
            if not isinstance(git_url, str) or _normalize_repo_url(git_url) != expected_url:
                errors.append(
                    f"arkhe-federation-proto must point to {policy.expected_repo_url} in {dep_id}: {spec!r}"
                )

            raw_rev = spec.get("rev")
            if not isinstance(raw_rev, str) or not HEX_SHA_RE.match(raw_rev.strip()):
                errors.append(
                    f"arkhe-federation-proto must pin an explicit git commit SHA in {dep_id}: {spec!r}"
                )
                continue

            pin_rev = raw_rev.strip().lower()
            resolved_pin = pin_rev
            if chain_is_git and canonical_full_sha is not None:
                resolved_commit = _git_rev_parse_commit(chain_dir, pin_rev)
                if resolved_commit is None:
                    errors.append(
                        f"arkhe-federation-proto rev '{pin_rev}' in {dep_id} does not exist in {chain_dir}"
                    )
                    continue
                resolved_pin = resolved_commit
                if not _git_is_ancestor(chain_dir, canonical_full_sha, resolved_pin):
                    errors.append(
                        f"obsolete arkhe-federation-proto rev '{resolved_pin}' in {dep_id}: "
                        f"must include canonical proto commit '{canonical_full_sha}'"
                    )
            else:
                if not _shas_equivalent_without_git(pin_rev, canonical_sha):
                    errors.append(
                        f"obsolete or mismatched arkhe-federation-proto rev '{pin_rev}' in {dep_id}: "
                        f"expected canonical proto commit '{canonical_sha}'"
                    )

            observed_pins[dep_id] = resolved_pin

    if len(observed_pins) > 1:
        pins_list = list(observed_pins.items())
        first_label, first_sha = pins_list[0]
        divergent = False
        for _, other_sha in pins_list[1:]:
            if chain_is_git and canonical_full_sha is not None:
                if other_sha != first_sha:
                    divergent = True
                    break
            elif not _shas_equivalent_without_git(first_sha, other_sha):
                divergent = True
                break

        if divergent:
            summary = ", ".join(f"{label}={sha}" for label, sha in pins_list)
            errors.append(
                f"divergent arkhe-federation-proto pins across consumers (expected single converged SHA): {summary}"
            )

    return errors, observed_pins


def _discover_quadratic_agi_dir(arkhe_dir: Path, chain_dir: Path) -> Path | None:
    for base in (arkhe_dir.parent, chain_dir.parent):
        candidate = (base / "quadratic-agi").resolve()
        if candidate.is_dir():
            return candidate
    return None


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Verify canonical Protobuf contract parity and cross-repo arkhe-federation-proto "
            "pin convergence across arkhe, arkhe-chain, and quadratic-agi."
        )
    )
    parser.add_argument("arkhe_repo_dir", help="Path to local rafael-arkhe/arkhe checkout")
    parser.add_argument(
        "arkhe_chain_repo_dir", help="Path to local rafael-arkhe/arkhe-chain checkout"
    )
    parser.add_argument(
        "quadratic_agi_repo_dir",
        nargs="?",
        default=None,
        help="Optional path to local rafael-arkhe/quadratic-agi checkout",
    )
    parser.add_argument(
        "--quadratic-agi-dir",
        dest="quadratic_agi_dir_flag",
        default=None,
        help="Explicit path to local rafael-arkhe/quadratic-agi checkout",
    )
    parser.add_argument(
        "--min-canonical-sha",
        default=None,
        help="Override minimum canonical commit SHA for integration/arkhe-federation-proto",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    arkhe_dir = Path(args.arkhe_repo_dir).resolve()
    chain_dir = Path(args.arkhe_chain_repo_dir).resolve()
    explicit_quadratic = args.quadratic_agi_dir_flag or args.quadratic_agi_repo_dir
    quadratic_dir = (
        Path(explicit_quadratic).resolve()
        if explicit_quadratic is not None
        else _discover_quadratic_agi_dir(arkhe_dir, chain_dir)
    )

    chain_proto = (
        chain_dir / "integration/arkhe-federation-proto/proto/arkhe/federation/v1/federation.proto"
    )
    chain_proto_lib_rs = chain_dir / "integration/arkhe-federation-proto/src/lib.rs"

    errors: list[str] = []
    if not chain_proto.is_file():
        errors.append(f"missing canonical arkhe-chain proto: {chain_proto}")

    # Post-arkhe#553: ensure no duplicate federation.proto exists inside arkhe.
    duplicate_protos = list((arkhe_dir / "safe-core-monorepo").rglob("federation.proto"))
    for dup in duplicate_protos:
        errors.append(
            f"duplicate federation.proto found in arkhe (must live only in arkhe-chain): {dup}"
        )

    repo_dirs: dict[str, Path] = {"arkhe": arkhe_dir}
    if quadratic_dir is not None:
        if not quadratic_dir.is_dir():
            errors.append(f"missing quadratic-agi repository directory: {quadratic_dir}")
        else:
            repo_dirs["quadratic-agi"] = quadratic_dir

    try:
        pin_policy = FederationProtoPinPolicy.for_chain_repo(
            chain_dir,
            min_canonical_sha=args.min_canonical_sha,
        )
    except ValueError as exc:
        errors.append(str(exc))
        observed_pins: dict[str, str] = {}
        min_canonical_sha = args.min_canonical_sha or DEFAULT_MIN_CANONICAL_PROTO_SHA
    else:
        pin_errors, observed_pins = validate_federation_proto_pins(
            repo_dirs=repo_dirs,
            policy=pin_policy,
            chain_dir=chain_dir,
        )
        errors.extend(pin_errors)
        min_canonical_sha = pin_policy.min_canonical_sha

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
                "min_canonical_proto_sha": min_canonical_sha,
                "pinned_proto_revs": observed_pins,
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
