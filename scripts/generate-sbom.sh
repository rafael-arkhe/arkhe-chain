#!/usr/bin/env bash
set -euo pipefail

# Authentic SPDX-2.3 and CycloneDX 1.5 SBOM generator for rafael-arkhe/arkhe-chain.
# Usage: scripts/generate-sbom.sh [OUTPUT_DIR] [ARTIFACT_PATH]
#
# - Computes the real SHA-256 digest of ARTIFACT_PATH (default: Cargo.lock).
# - Extracts workspace crates and resolved dependencies from `cargo metadata --locked`
#   and `Cargo.lock` checksums.
# - Emits:
#   - $OUTPUT_DIR/<prefix>.part-001.spdx.json, <prefix>.part-002.spdx.json, ...
#     (complete deterministic SPDX-2.3 shards of at most 256 packages each,
#      every shard binding the target artifact SHA-256)
#   - $OUTPUT_DIR/<prefix>.cdx.json  (CycloneDX 1.5 full dependency inventory)

OUTPUT_DIR="${1:-dist/sbom}"
ARTIFACT_PATH="${2:-Cargo.lock}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
PYTHON_BIN="$(command -v python3 || command -v python)"

mkdir -p "$OUTPUT_DIR"

"$PYTHON_BIN" - "$REPO_ROOT" "$ARTIFACT_PATH" "$OUTPUT_DIR" <<'PY'
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

repo_root = Path(sys.argv[1]).resolve()
artifact_arg = Path(sys.argv[2])
artifact_path = artifact_arg if artifact_arg.is_absolute() else (Path.cwd() / artifact_arg)
if not artifact_path.is_file():
    artifact_path = repo_root / artifact_arg
if not artifact_path.is_file():
    raise SystemExit(f"ERROR: artifact not found: {sys.argv[2]}")

output_dir = Path(sys.argv[3])
prefix = artifact_path.stem if artifact_path.suffix == ".zip" else "arkhe-os"
cdx_file = output_dir / f"{prefix}.cdx.json"

# 1. Real SHA-256 digest of the target artifact.
h = hashlib.sha256()
with artifact_path.open("rb") as f:
    for chunk in iter(lambda: f.read(65536), b""):
        h.update(chunk)
artifact_sha256 = h.hexdigest()

# 2. Parse Cargo.lock for crate SHA-256 checksums.
lock_path = repo_root / "Cargo.lock"
lock_checksums: dict[tuple[str, str], str] = {}
if lock_path.is_file():
    lock_data = tomllib.loads(lock_path.read_text(encoding="utf-8"))
    for pkg in lock_data.get("package", []):
        checksum = pkg.get("checksum")
        if checksum:
            lock_checksums[(pkg["name"], pkg["version"])] = checksum

# 3. Run cargo metadata --locked to obtain authentic resolved packages and graph.
meta = json.loads(
    subprocess.check_output(
        ["cargo", "metadata", "--locked", "--format-version", "1"],
        cwd=str(repo_root),
        stderr=subprocess.DEVNULL,
    )
)

packages_by_id = {p["id"]: p for p in meta["packages"]}
workspace_member_ids = set(meta.get("workspace_members", []))
resolve_nodes = {n["id"]: n for n in (meta.get("resolve") or {}).get("nodes", [])}

created_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sanitize_spdx_id(raw: str) -> str:
    return re.sub(r"[^A-Za-z0-9.-]", "-", raw)


def normalize_spdx_license(raw: str | None, pkg_name: str, pkg_version: str) -> str:
    if raw is None or not raw.strip():
        raise SystemExit(
            f"ERROR: crate {pkg_name}@{pkg_version} is missing a declared SPDX license field"
        )
    # Normalize legacy Cargo slash syntax ("MIT/Apache-2.0") to valid SPDX-2.3 OR.
    parts = [part.strip() for part in raw.split("/") if part.strip()]
    if not parts:
        raise SystemExit(
            f"ERROR: crate {pkg_name}@{pkg_version} has an empty SPDX license expression"
        )
    expr = " OR ".join(parts)
    # Collapse excess whitespace.
    return re.sub(r"\s+", " ", expr).strip()


def pkg_download_location(pkg: dict) -> str:
    source = pkg.get("source")
    if not source:
        return "https://github.com/rafael-arkhe/arkhe-chain"
    if source.startswith("registry+"):
        return f"https://crates.io/api/v1/crates/{pkg['name']}/{pkg['version']}/download"
    if source.startswith("git+"):
        return source[len("git+"):]
    return "NOASSERTION"


def pkg_copyright(pkg: dict) -> str:
    authors = pkg.get("authors") or []
    if authors:
        return "Copyright " + ", ".join(authors[:3])
    return f"Copyright {pkg['name']} contributors"


# Include all workspace members first, then every remaining resolved transitive
# crate, sorted deterministically so no dependency is silently dropped.
ordered_workspace = sorted(
    (packages_by_id[i] for i in workspace_member_ids if i in packages_by_id),
    key=lambda p: (p["name"], p["version"], p["id"]),
)
ordered_transitive = sorted(
    (p for p in meta["packages"] if p["id"] not in workspace_member_ids),
    key=lambda p: (p["name"], p["version"], p["id"]),
)
all_ordered_packages = ordered_workspace + ordered_transitive

root_package = {
    "SPDXID": "SPDXRef-Package-arkhe-chain-root",
    "name": artifact_path.name,
    "versionInfo": "0.1.0",
    "downloadLocation": "https://github.com/rafael-arkhe/arkhe-chain",
    "filesAnalyzed": False,
    "licenseConcluded": "Apache-2.0 OR MIT",
    "licenseDeclared": "Apache-2.0 OR MIT",
    "copyrightText": "Copyright Arkhe Contributors",
    "checksums": [
        {
            "algorithm": "SHA256",
            "checksumValue": artifact_sha256,
        }
    ],
}

seen_spdx_ids = {"SPDXRef-DOCUMENT", "SPDXRef-Package-arkhe-chain-root"}
dep_entries: list[dict] = []

for pkg in all_ordered_packages:
    spdx_id = f"SPDXRef-Package-{sanitize_spdx_id(pkg['name'])}-{sanitize_spdx_id(pkg['version'])}"
    if spdx_id in seen_spdx_ids:
        spdx_id = f"{spdx_id}-{hashlib.sha256(pkg['id'].encode()).hexdigest()[:8]}"
    seen_spdx_ids.add(spdx_id)
    lic = normalize_spdx_license(pkg.get("license"), pkg["name"], pkg["version"])
    entry: dict = {
        "SPDXID": spdx_id,
        "name": pkg["name"],
        "versionInfo": pkg["version"],
        "downloadLocation": pkg_download_location(pkg),
        "filesAnalyzed": False,
        "licenseConcluded": lic,
        "licenseDeclared": lic,
        "copyrightText": pkg_copyright(pkg),
    }
    checksum = lock_checksums.get((pkg["name"], pkg["version"]))
    if checksum:
        entry["checksums"] = [{"algorithm": "SHA256", "checksumValue": checksum}]
    dep_entries.append(entry)

# Partition into deterministic SPDX-2.3 shard files of at most 256 packages each
# (1 root package binding artifact_sha256 + up to 255 resolved crates), matching
# arkhe-spdx-eval's pinned 256-package limit without dropping any crate.
MAX_SPDX_PACKAGES = 256
MAX_DEPS_PER_SHARD = MAX_SPDX_PACKAGES - 1
chunks = [
    dep_entries[i : i + MAX_DEPS_PER_SHARD]
    for i in range(0, len(dep_entries), MAX_DEPS_PER_SHARD)
] or [[]]

# Remove any stale shard or monolithic SPDX files for this prefix.
for stale in output_dir.glob(f"{prefix}.part-*.spdx.json"):
    stale.unlink()
monolithic = output_dir / f"{prefix}.spdx.json"
if monolithic.exists():
    monolithic.unlink()

total_parts = len(chunks)
shard_paths: list[Path] = []
for part_idx, chunk in enumerate(chunks, start=1):
    spdx_packages = [root_package, *chunk]
    assert len(spdx_packages) <= MAX_SPDX_PACKAGES
    spdx_relationships = [
        {
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": "SPDXRef-Package-arkhe-chain-root",
        }
    ]
    for entry in chunk:
        spdx_relationships.append(
            {
                "spdxElementId": "SPDXRef-Package-arkhe-chain-root",
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": entry["SPDXID"],
            }
        )
    spdx_doc = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"arkhe-chain-{artifact_path.name}-part-{part_idx:03d}-of-{total_parts:03d}",
        "documentNamespace": (
            f"https://arkhe.os/spdx/arkhe-chain-{artifact_sha256[:16]}-part-{part_idx:03d}"
        ),
        "creationInfo": {
            "creators": ["Tool: arkhe-sbom-generator-2.0"],
            "created": created_utc,
        },
        "documentDescribes": ["SPDXRef-Package-arkhe-chain-root"],
        "packages": spdx_packages,
        "relationships": spdx_relationships,
    }
    shard_file = output_dir / f"{prefix}.part-{part_idx:03d}.spdx.json"
    shard_file.write_text(json.dumps(spdx_doc, indent=2) + "\n", encoding="utf-8")
    shard_paths.append(shard_file)

# 4. Build full CycloneDX 1.5 SBOM with every resolved package and real hashes.
all_packages = sorted(meta["packages"], key=lambda p: (p["name"], p["version"], p["id"]))
bom_ref_by_id: dict[str, str] = {}
cdx_components = []
for pkg in all_packages:
    purl = f"pkg:cargo/{pkg['name']}@{pkg['version']}"
    bom_ref = f"{pkg['name']}@{pkg['version']}"
    if bom_ref in bom_ref_by_id.values():
        bom_ref = f"{bom_ref}#{hashlib.sha256(pkg['id'].encode()).hexdigest()[:8]}"
    bom_ref_by_id[pkg["id"]] = bom_ref
    lic = normalize_spdx_license(pkg.get("license"), pkg["name"], pkg["version"])
    comp: dict = {
        "type": "library",
        "bom-ref": bom_ref,
        "name": pkg["name"],
        "version": pkg["version"],
        "purl": purl,
        "licenses": [{"expression": lic}],
    }
    checksum = lock_checksums.get((pkg["name"], pkg["version"]))
    if checksum:
        comp["hashes"] = [{"alg": "SHA-256", "content": checksum}]
    cdx_components.append(comp)

cdx_dependencies = [
    {
        "ref": f"arkhe-chain@0.1.0",
        "dependsOn": sorted(
            bom_ref_by_id[i] for i in workspace_member_ids if i in bom_ref_by_id
        ),
    }
]
for node_id in sorted(resolve_nodes):
    if node_id not in bom_ref_by_id:
        continue
    deps = sorted(
        bom_ref_by_id[d]
        for d in resolve_nodes[node_id].get("dependencies", [])
        if d in bom_ref_by_id
    )
    cdx_dependencies.append({"ref": bom_ref_by_id[node_id], "dependsOn": deps})

cdx_doc = {
    "$schema": "http://cyclonedx.org/schema/bom-1.5.schema.json",
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "version": 1,
    "metadata": {
        "timestamp": created_utc,
        "tools": [{"vendor": "Arkhe", "name": "arkhe-sbom-generator", "version": "2.0"}],
        "component": {
            "type": "application",
            "bom-ref": "arkhe-chain@0.1.0",
            "name": artifact_path.name,
            "version": "0.1.0",
            "hashes": [{"alg": "SHA-256", "content": artifact_sha256}],
            "licenses": [{"expression": "Apache-2.0 OR MIT"}],
        },
    },
    "components": cdx_components,
    "dependencies": cdx_dependencies,
}

cdx_file.write_text(json.dumps(cdx_doc, indent=2) + "\n", encoding="utf-8")

print(
    f"Generated {len(shard_paths)} SPDX-2.3 shard(s) covering {len(dep_entries)} crates "
    f"and CycloneDX 1.5 ({len(cdx_components)} components) for {artifact_path.name} "
    f"(sha256={artifact_sha256}) at {output_dir}"
)
PY
