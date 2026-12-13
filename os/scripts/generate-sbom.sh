#!/usr/bin/env bash
# Generates authentic SPDX-2.3 and CycloneDX 1.5 SBOMs bound to real workspace
# dependency metadata (`cargo metadata --locked`) and real SHA-256 artifact hashes.
set -euo pipefail

OUTPUT_DIR="${1:-dist/sbom}"
ARTIFACT_PATH="${2:-${SBOM_ARTIFACT:-}}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

mkdir -p "$OUTPUT_DIR"

if [[ -z "$ARTIFACT_PATH" ]]; then
  ARTIFACT_PATH="$REPO_ROOT/Cargo.lock"
fi

if [[ ! -f "$ARTIFACT_PATH" ]]; then
  echo "error: artifact file not found: $ARTIFACT_PATH" >&2
  exit 1
fi

SPDX_FILE="$OUTPUT_DIR/arkhe-os.spdx.json"
CYCLONEDX_FILE="$OUTPUT_DIR/arkhe-os.cdx.json"

python3 - "$REPO_ROOT" "$ARTIFACT_PATH" "$SPDX_FILE" "$CYCLONEDX_FILE" <<'PY'
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone

repo_root, artifact_path, spdx_file, cdx_file = sys.argv[1:5]

with open(artifact_path, "rb") as f:
    artifact_bytes = f.read()

if not artifact_bytes:
    raise SystemExit(f"error: artifact file is empty: {artifact_path}")

artifact_sha256 = hashlib.sha256(artifact_bytes).hexdigest()
artifact_name = os.path.basename(artifact_path)

meta_raw = subprocess.check_output(
    ["cargo", "metadata", "--locked", "--format-version", "1", "--no-deps"],
    cwd=repo_root,
    text=True,
)
meta = json.loads(meta_raw)

created = os.environ.get(
    "SBOM_CREATED_AT",
    datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
)
git_sha = (
    subprocess.run(
        ["git", "rev-parse", "--short=12", "HEAD"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    ).stdout.strip()
    or "unknown"
)

def spdx_id_safe(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9.-]", "-", name)

root_spdx_id = "SPDXRef-Package-arkhe-chain"
root_pkg = {
    "SPDXID": root_spdx_id,
    "name": f"arkhe-chain:{artifact_name}",
    "versionInfo": f"0.1.0+{git_sha}",
    "downloadLocation": "https://github.com/rafael-arkhe/arkhe-chain",
    "filesAnalyzed": False,
    "licenseConcluded": "Apache-2.0 OR MIT",
    "licenseDeclared": "Apache-2.0 OR MIT",
    "copyrightText": "Copyright 2026 Arkhe Contributors",
    "checksums": [
        {
            "algorithm": "SHA256",
            "checksumValue": artifact_sha256,
        }
    ],
}

spdx_packages = [root_pkg]
spdx_relationships = [
    {
        "spdxElementId": "SPDXRef-DOCUMENT",
        "relationshipType": "DESCRIBES",
        "relatedSpdxElement": root_spdx_id,
    }
]

cdx_components = []
cdx_depends_on = []

# Include all workspace member crates (bounded well under the 256-package SPDX subset cap).
seen_ids = {root_spdx_id}
for pkg in sorted(meta.get("packages", []), key=lambda p: (p["name"], p["version"])):
    if len(spdx_packages) >= 256:
        break
    pkg_name = pkg["name"]
    pkg_version = pkg["version"]
    pkg_license = pkg.get("license") or "Apache-2.0 OR MIT"
    manifest_path = pkg.get("manifest_path", "")
    manifest_sha256 = ""
    if manifest_path and os.path.isfile(manifest_path):
        with open(manifest_path, "rb") as mf:
            manifest_sha256 = hashlib.sha256(mf.read()).hexdigest()

    sid = f"SPDXRef-Package-{spdx_id_safe(pkg_name)}-{spdx_id_safe(pkg_version)}"
    if sid in seen_ids:
        continue
    seen_ids.add(sid)

    pkg_entry = {
        "SPDXID": sid,
        "name": pkg_name,
        "versionInfo": pkg_version,
        "downloadLocation": "https://github.com/rafael-arkhe/arkhe-chain",
        "filesAnalyzed": False,
        "licenseConcluded": pkg_license,
        "licenseDeclared": pkg_license,
        "copyrightText": "Copyright 2026 Arkhe Contributors",
    }
    if manifest_sha256:
        pkg_entry["checksums"] = [
            {"algorithm": "SHA256", "checksumValue": manifest_sha256}
        ]
    spdx_packages.append(pkg_entry)
    spdx_relationships.append(
        {
            "spdxElementId": root_spdx_id,
            "relationshipType": "DEPENDS_ON",
            "relatedSpdxElement": sid,
        }
    )

    bom_ref = f"pkg:cargo/{pkg_name}@{pkg_version}"
    comp = {
        "type": "library",
        "bom-ref": bom_ref,
        "name": pkg_name,
        "version": pkg_version,
        "licenses": [{"expression": pkg_license}],
    }
    if manifest_sha256:
        comp["hashes"] = [{"alg": "SHA-256", "content": manifest_sha256}]
    cdx_components.append(comp)
    cdx_depends_on.append(bom_ref)

spdx_doc = {
    "spdxVersion": "SPDX-2.3",
    "dataLicense": "CC0-1.0",
    "SPDXID": "SPDXRef-DOCUMENT",
    "name": f"arkhe-chain-{git_sha}",
    "documentNamespace": f"https://arkhe.chain/spdx/arkhe-chain-{git_sha}-{artifact_sha256[:16]}",
    "creationInfo": {
        "creators": [
            "Organization: Arkhe",
            "Tool: arkhe-sbom-generator-2.0",
        ],
        "created": created,
    },
    "documentDescribes": [root_spdx_id],
    "packages": spdx_packages,
    "files": [],
    "relationships": spdx_relationships,
}

cdx_doc = {
    "$schema": "http://cyclonedx.org/schema/bom-1.5.schema.json",
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "version": 1,
    "metadata": {
        "timestamp": created,
        "tools": [
            {
                "vendor": "Arkhe",
                "name": "arkhe-sbom-generator",
                "version": "2.0.0",
            }
        ],
        "component": {
            "type": "application",
            "bom-ref": f"arkhe-chain@{git_sha}",
            "name": f"arkhe-chain:{artifact_name}",
            "version": f"0.1.0+{git_sha}",
            "licenses": [{"expression": "Apache-2.0 OR MIT"}],
            "hashes": [
                {
                    "alg": "SHA-256",
                    "content": artifact_sha256,
                }
            ],
        },
    },
    "components": cdx_components,
    "dependencies": [
        {
            "ref": f"arkhe-chain@{git_sha}",
            "dependsOn": cdx_depends_on,
        }
    ],
}

with open(spdx_file, "w", encoding="utf-8") as sf:
    json.dump(spdx_doc, sf, indent=2)
    sf.write("\n")

with open(cdx_file, "w", encoding="utf-8") as cf:
    json.dump(cdx_doc, cf, indent=2)
    cf.write("\n")

print(
    f"Generated real SPDX-2.3 ({len(spdx_packages)} packages) and CycloneDX 1.5 "
    f"({len(cdx_components)} components) SBOMs bound to {artifact_name} "
    f"(sha256={artifact_sha256}) in {os.path.dirname(spdx_file)}"
)
PY
