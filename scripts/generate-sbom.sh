#!/usr/bin/env bash
set -euo pipefail

# Authentic SPDX-2.3 and CycloneDX 1.5 SBOM generator for rafael-arkhe/arkhe-chain.
# Usage: scripts/generate-sbom.sh [OUTPUT_DIR] [ARTIFACT_PATH] [BASENAME]
#
# - Computes the real SHA-256 digest of ARTIFACT_PATH (default: Cargo.lock).
# - Extracts all workspace crates and resolved direct + transitive dependencies
#   from `cargo metadata --locked` and `Cargo.lock` checksums.
# - Fails closed on any crate with an empty/missing license or if the total
#   SPDX package count exceeds MAX_SPDX_PACKAGES (4096).
# - Emits:
#   - $OUTPUT_DIR/${BASENAME}.spdx.json (complete SPDX-2.3 SBOM verifiable by arkhe-verify-cli)
#   - $OUTPUT_DIR/${BASENAME}.cdx.json  (CycloneDX 1.5 full dependency inventory)

OUTPUT_DIR="${1:-dist/sbom}"
ARTIFACT_PATH="${2:-Cargo.lock}"
BASENAME="${3:-arkhe-os}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

mkdir -p "$OUTPUT_DIR"

SPDX_FILE="$OUTPUT_DIR/${BASENAME}.spdx.json"
CYCLONEDX_FILE="$OUTPUT_DIR/${BASENAME}.cdx.json"

PYTHON_BIN="$(command -v python3 || command -v python)"
"$PYTHON_BIN" - "$REPO_ROOT" "$ARTIFACT_PATH" "$SPDX_FILE" "$CYCLONEDX_FILE" <<'PY'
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

spdx_file = Path(sys.argv[3])
cdx_file = Path(sys.argv[4])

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


def normalize_spdx_license(raw: str | None, pkg_label: str) -> str:
    if not raw or not raw.strip():
        raise SystemExit(
            f"ERROR: crate {pkg_label} has an empty or missing license field; "
            "refusing to fabricate a default license"
        )
    # Normalize legacy Cargo slash syntax ("MIT/Apache-2.0") to valid SPDX-2.3 OR.
    parts = [part.strip() for part in raw.split("/") if part.strip()]
    if not parts:
        raise SystemExit(
            f"ERROR: crate {pkg_label} has an invalid empty license expression; "
            "refusing to fabricate a default license"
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


# Include all resolved workspace members, direct dependencies, and transitive
# dependencies from `cargo metadata --locked`, failing closed if the total
# exceeds arkhe-spdx-eval's MAX_SPDX_PACKAGES bound (4096).
direct_dep_ids: set[str] = set()
for wm_id in workspace_member_ids:
    node = resolve_nodes.get(wm_id)
    if node:
        for dep_id in node.get("dependencies", []):
            if dep_id not in workspace_member_ids:
                direct_dep_ids.add(dep_id)

transitive_dep_ids = set(packages_by_id.keys()) - workspace_member_ids - direct_dep_ids

ordered_workspace = sorted(
    (packages_by_id[i] for i in workspace_member_ids if i in packages_by_id),
    key=lambda p: (p["name"], p["version"], p["id"]),
)
ordered_direct = sorted(
    (packages_by_id[i] for i in direct_dep_ids if i in packages_by_id),
    key=lambda p: (p["name"], p["version"], p["id"]),
)
ordered_transitive = sorted(
    (packages_by_id[i] for i in transitive_dep_ids if i in packages_by_id),
    key=lambda p: (p["name"], p["version"], p["id"]),
)

spdx_packages = [
    {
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
]
spdx_relationships = [
    {
        "spdxElementId": "SPDXRef-DOCUMENT",
        "relationshipType": "DESCRIBES",
        "relatedSpdxElement": "SPDXRef-Package-arkhe-chain-root",
    }
]

seen_spdx_ids = {"SPDXRef-DOCUMENT", "SPDXRef-Package-arkhe-chain-root"}
MAX_SPDX_PACKAGES = 4096

all_resolved = ordered_workspace + ordered_direct + ordered_transitive
if 1 + len(all_resolved) > MAX_SPDX_PACKAGES:
    raise SystemExit(
        f"ERROR: resolved SPDX package count ({1 + len(all_resolved)}) exceeds "
        f"verifier limit ({MAX_SPDX_PACKAGES})"
    )

for pkg in all_resolved:
    base_spdx_id = f"SPDXRef-Package-{sanitize_spdx_id(pkg['name'])}-{sanitize_spdx_id(pkg['version'])}"
    spdx_id = base_spdx_id
    if spdx_id in seen_spdx_ids:
        suffix = hashlib.sha256(pkg["id"].encode("utf-8")).hexdigest()[:8]
        spdx_id = f"{base_spdx_id}-{suffix}"
    seen_spdx_ids.add(spdx_id)
    lic = normalize_spdx_license(pkg.get("license"), f"{pkg['name']}@{pkg['version']}")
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
    spdx_packages.append(entry)
    spdx_relationships.append(
        {
            "spdxElementId": "SPDXRef-Package-arkhe-chain-root",
            "relationshipType": "DEPENDS_ON",
            "relatedSpdxElement": spdx_id,
        }
    )

if len(spdx_packages) > MAX_SPDX_PACKAGES:
    raise SystemExit(
        f"ERROR: emitted SPDX package count ({len(spdx_packages)}) exceeds "
        f"verifier limit ({MAX_SPDX_PACKAGES})"
    )

spdx_doc = {
    "spdxVersion": "SPDX-2.3",
    "dataLicense": "CC0-1.0",
    "SPDXID": "SPDXRef-DOCUMENT",
    "name": f"arkhe-chain-{artifact_path.name}",
    "documentNamespace": f"https://arkhe.os/spdx/arkhe-chain-{artifact_sha256[:16]}",
    "creationInfo": {
        "creators": ["Tool: arkhe-sbom-generator-2.0"],
        "created": created_utc,
    },
    "documentDescribes": ["SPDXRef-Package-arkhe-chain-root"],
    "packages": spdx_packages,
    "relationships": spdx_relationships,
}

spdx_file.write_text(json.dumps(spdx_doc, indent=2) + "\n", encoding="utf-8")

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
    lic = normalize_spdx_license(pkg.get("license"), f"{pkg['name']}@{pkg['version']}")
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
    f"Generated SPDX-2.3 ({len(spdx_packages)} packages) and CycloneDX 1.5 "
    f"({len(cdx_components)} components) for {artifact_path.name} "
    f"(sha256={artifact_sha256}) at {spdx_file.parent}"
)
PY
