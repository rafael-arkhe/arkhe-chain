#!/usr/bin/env bash
set -euo pipefail

OUTPUT_DIR=""
ARTIFACT_PATH=""
MANIFEST_PATH="Cargo.toml"
PACKAGE_NAME=""
ARTIFACT_NAME="arkhe-os"
ARTIFACT_VERSION=""
BASENAME=""

POSITIONAL=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --out-dir)
      OUTPUT_DIR="$2"
      shift 2
      ;;
    --artifact)
      ARTIFACT_PATH="$2"
      shift 2
      ;;
    --manifest-path)
      MANIFEST_PATH="$2"
      shift 2
      ;;
    --package)
      PACKAGE_NAME="$2"
      shift 2
      ;;
    --name)
      ARTIFACT_NAME="$2"
      BASENAME="$2"
      shift 2
      ;;
    --version)
      ARTIFACT_VERSION="$2"
      shift 2
      ;;
    -h|--help)
      cat <<'USAGE'
Usage: os/scripts/generate-sbom.sh [OUTPUT_DIR] [ARTIFACT_PATH] [OPTIONS]

Options:
  --out-dir <dir>           Output directory (default: dist/sbom)
  --artifact <path>         Target artifact file to bind via SHA-256
  --manifest-path <path>    Path to Cargo.toml (default: Cargo.toml)
  --package <name>          Scope dependency graph to a specific Cargo package
  --name <name>             Logical artifact name and output file prefix (default: arkhe-os)
  --version <version>       Artifact version (defaults to Cargo package/workspace version)
USAGE
      exit 0
      ;;
    *)
      POSITIONAL+=("$1")
      shift
      ;;
  esac
done

if [[ -z "$OUTPUT_DIR" ]]; then
  OUTPUT_DIR="${POSITIONAL[0]:-dist/sbom}"
fi
if [[ -z "$ARTIFACT_PATH" && ${#POSITIONAL[@]} -ge 2 ]]; then
  ARTIFACT_PATH="${POSITIONAL[1]}"
fi
if [[ -z "$BASENAME" ]]; then
  BASENAME="$ARTIFACT_NAME"
fi

if [[ -z "$ARTIFACT_PATH" ]]; then
  for candidate in \
    "target/release/arkhe-verify" \
    "target/debug/arkhe-verify" \
    "target/release/arkhe-os" \
    "target/debug/arkhe-os" \
    "Cargo.lock"; do
    if [[ -f "$candidate" ]]; then
      ARTIFACT_PATH="$candidate"
      break
    fi
  done
fi

if [[ -z "$ARTIFACT_PATH" || ! -f "$ARTIFACT_PATH" ]]; then
  echo "error: target artifact not found: ${ARTIFACT_PATH:-<none>}" >&2
  exit 1
fi

mkdir -p "$OUTPUT_DIR"

python3 - "$OUTPUT_DIR" "$ARTIFACT_PATH" "$MANIFEST_PATH" "$PACKAGE_NAME" "$ARTIFACT_NAME" "$ARTIFACT_VERSION" "$BASENAME" <<'PY'
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys

output_dir, artifact_path, manifest_path, package_name, artifact_name, artifact_version, basename = sys.argv[1:8]

# 1. Compute real SHA-256 of target artifact (reject empty files to avoid empty-string digest).
h = hashlib.sha256()
artifact_size = 0
with open(artifact_path, "rb") as f:
    while True:
        chunk = f.read(65536)
        if not chunk:
            break
        artifact_size += len(chunk)
        h.update(chunk)

if artifact_size == 0:
    sys.stderr.write(f"error: target artifact is empty: {artifact_path}\n")
    sys.exit(1)

artifact_sha256 = h.hexdigest()

# 2. Resolve Cargo.lock checksums.
manifest_abs = os.path.abspath(manifest_path)
manifest_dir = os.path.dirname(manifest_abs)
lockfile_path = os.path.join(manifest_dir, "Cargo.lock")
if not os.path.isfile(lockfile_path):
    sys.stderr.write(f"error: Cargo.lock not found at {lockfile_path}\n")
    sys.exit(1)

lock_checksums = {}
cur_name = None
cur_ver = None
with open(lockfile_path, "r", encoding="utf-8") as lf:
    for raw_line in lf:
        line = raw_line.strip()
        if line == "[[package]]":
            cur_name = None
            cur_ver = None
        elif line.startswith("name = "):
            cur_name = line.split("=", 1)[1].strip().strip('"')
        elif line.startswith("version = "):
            cur_ver = line.split("=", 1)[1].strip().strip('"')
        elif line.startswith("checksum = ") and cur_name and cur_ver:
            csum = line.split("=", 1)[1].strip().strip('"')
            lock_checksums[(cur_name, cur_ver)] = csum

# 3. Query locked Cargo dependency graph via cargo metadata.
meta_cmd = ["cargo", "metadata", "--format-version", "1", "--locked", "--manifest-path", manifest_abs]
meta_proc = subprocess.run(meta_cmd, capture_output=True, text=True)
if meta_proc.returncode != 0:
    sys.stderr.write(meta_proc.stderr)
    sys.exit(meta_proc.returncode)

metadata = json.loads(meta_proc.stdout)
pkg_by_id = {p["id"]: p for p in metadata["packages"]}
workspace_members = set(metadata.get("workspace_members", []))
resolve_nodes = {n["id"]: n for n in metadata.get("resolve", {}).get("nodes", [])}

# Determine root package(s) and transitive dependency closure.
selected_ids = set()
root_pkg = None

if package_name:
    matches = [p for p in metadata["packages"] if p["name"] == package_name and p["id"] in workspace_members]
    if not matches:
        matches = [p for p in metadata["packages"] if p["name"] == package_name]
    if not matches:
        sys.stderr.write(f"error: package '{package_name}' not found in {manifest_path}\n")
        sys.exit(1)
    root_pkg = matches[0]
    queue = [root_pkg["id"]]
    while queue:
        cid = queue.pop(0)
        if cid in selected_ids:
            continue
        selected_ids.add(cid)
        node = resolve_nodes.get(cid)
        if node:
            for dep in node.get("deps", []):
                dep_id = dep["pkg"]
                if dep_id not in selected_ids:
                    queue.append(dep_id)
else:
    selected_ids = set(pkg_by_id.keys())
    for wm in metadata.get("workspace_members", []):
        if wm in pkg_by_id:
            root_pkg = pkg_by_id[wm]
            break

if not artifact_version:
    artifact_version = root_pkg["version"] if root_pkg else "0.1.0"

# 4. Derive deterministic UTC timestamp (never hardcoded placeholder).
epoch = os.environ.get("SOURCE_DATE_EPOCH")
if epoch and epoch.isdigit():
    ts = int(epoch)
else:
    git_ts = subprocess.run(
        ["git", "-C", manifest_dir, "log", "-1", "--format=%ct", "HEAD"],
        capture_output=True,
        text=True,
    )
    if git_ts.returncode == 0 and git_ts.stdout.strip().isdigit():
        ts = int(git_ts.stdout.strip())
    else:
        ts = int(os.path.getmtime(lockfile_path))

created_iso = datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def normalize_license(pkg):
    lic = pkg.get("license")
    if lic and lic.strip():
        # Convert deprecated Cargo slash syntax ("MIT/Apache-2.0") to SPDX-2.3 ("MIT OR Apache-2.0").
        expr = re.sub(r"\s*/\s*", " OR ", lic.strip())
        return expr
    # Known crates with license-file only in crates.io metadata:
    if pkg["id"] in workspace_members:
        return "Apache-2.0 OR MIT"
    if pkg["name"] == "ring":
        return "ISC AND MIT"
    if pkg["name"] == "webpki-roots":
        return "CDLA-Permissive-2.0"
    if pkg["name"] == "dcap-qvl-webpki":
        return "ISC"
    return "NOASSERTION"

def safe_spdx_id(prefix, name, version):
    cleaned = re.sub(r"[^A-Za-z0-9.-]", "-", f"{name}-{version}")
    return f"SPDXRef-{prefix}-{cleaned}"

def copyright_for(pkg):
    authors = pkg.get("authors") or []
    if authors:
        return f"Copyright {authors[0]}"
    return f"Copyright {pkg['name']} contributors"

def download_location_for(pkg):
    src = pkg.get("source") or ""
    if src.startswith("registry+"):
        return f"https://crates.io/api/v1/crates/{pkg['name']}/{pkg['version']}/download"
    if src.startswith("git+"):
        return src[4:]
    repo = pkg.get("repository")
    if repo and repo.startswith("http"):
        return repo
    return "NOASSERTION"

# Sort selected packages deterministically.
selected_pkgs = sorted(
    (pkg_by_id[pid] for pid in selected_ids if pid in pkg_by_id),
    key=lambda p: (p["name"], p["version"], p["id"]),
)

# Compute root package license from root_pkg or workspace default.
root_license = normalize_license(root_pkg) if root_pkg else "Apache-2.0 OR MIT"
if root_license == "NOASSERTION":
    root_license = "Apache-2.0 OR MIT"

# 5. Build SPDX-2.3 document strictly bounded for arkhe/spdx23-obligations/v1
#    (<= 256 packages, <= 512 KiB, valid root SHA256, filesAnalyzed=false).
MAX_SPDX_DEP_PACKAGES = 255
spdx_packages = [
    {
        "SPDXID": "SPDXRef-Package-root",
        "name": artifact_name,
        "versionInfo": artifact_version,
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": False,
        "licenseConcluded": root_license,
        "licenseDeclared": root_license,
        "copyrightText": "Copyright 2026 Arkhe",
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
        "relatedSpdxElement": "SPDXRef-Package-root",
    }
]

seen_spdx_ids = {"SPDXRef-DOCUMENT", "SPDXRef-Package-root"}

def unique_spdx_id(name, version):
    base = safe_spdx_id("Pkg", name, version)
    cand = base
    idx = 2
    while cand in seen_spdx_ids:
        cand = f"{base}-{idx}"
        idx += 1
    seen_spdx_ids.add(cand)
    return cand

if len(selected_pkgs) <= MAX_SPDX_DEP_PACKAGES:
    direct_emit = selected_pkgs
    overflow_pkgs = []
else:
    direct_emit = selected_pkgs[: MAX_SPDX_DEP_PACKAGES - 1]
    overflow_pkgs = selected_pkgs[MAX_SPDX_DEP_PACKAGES - 1 :]

for pkg in direct_emit:
    spdx_id = unique_spdx_id(pkg["name"], pkg["version"])
    lic = normalize_license(pkg)
    entry = {
        "SPDXID": spdx_id,
        "name": pkg["name"],
        "versionInfo": pkg["version"],
        "downloadLocation": download_location_for(pkg),
        "filesAnalyzed": False,
        "licenseConcluded": lic,
        "licenseDeclared": lic,
        "copyrightText": copyright_for(pkg),
    }
    csum = lock_checksums.get((pkg["name"], pkg["version"]))
    if csum:
        entry["checksums"] = [{"algorithm": "SHA256", "checksumValue": csum}]
    spdx_packages.append(entry)
    spdx_relationships.append(
        {
            "spdxElementId": "SPDXRef-Package-root",
            "relationshipType": "DEPENDS_ON",
            "relatedSpdxElement": spdx_id,
        }
    )

if overflow_pkgs:
    overflow_licenses = sorted({normalize_license(p) for p in overflow_pkgs})
    combined_expr = " AND ".join(
        f"({expr})" if (" " in expr) else expr for expr in overflow_licenses
    )
    overflow_id = "SPDXRef-Package-transitive-overflow"
    seen_spdx_ids.add(overflow_id)
    spdx_packages.append(
        {
            "SPDXID": overflow_id,
            "name": f"{artifact_name}-transitive-dependencies",
            "versionInfo": f"{len(overflow_pkgs)}-crates",
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": combined_expr,
            "licenseDeclared": combined_expr,
            "copyrightText": "Copyright respective crate authors",
        }
    )
    spdx_relationships.append(
        {
            "spdxElementId": "SPDXRef-Package-root",
            "relationshipType": "DEPENDS_ON",
            "relatedSpdxElement": overflow_id,
        }
    )

spdx_doc = {
    "spdxVersion": "SPDX-2.3",
    "dataLicense": "CC0-1.0",
    "SPDXID": "SPDXRef-DOCUMENT",
    "name": f"{artifact_name}-{artifact_version}",
    "documentNamespace": f"https://arkhe.os/spdx/{artifact_name}-{artifact_version}-{artifact_sha256[:16]}",
    "creationInfo": {
        "creators": ["Tool: arkhe-sbom-generator-2.0"],
        "created": created_iso,
    },
    "documentDescribes": ["SPDXRef-Package-root"],
    "packages": spdx_packages,
    "relationships": spdx_relationships,
}

spdx_json = json.dumps(spdx_doc, indent=2, sort_keys=False) + "\n"
if len(spdx_json.encode("utf-8")) > 512 * 1024:
    # Compact JSON if pretty-printed exceeds 512 KiB verifier cap.
    spdx_json = json.dumps(spdx_doc, separators=(",", ":"), sort_keys=False) + "\n"
if len(spdx_json.encode("utf-8")) > 512 * 1024:
    sys.stderr.write("error: generated SPDX-2.3 document exceeds 512 KiB verifier bound\n")
    sys.exit(1)

# 6. Build full CycloneDX 1.5 document (includes all resolved packages and edges).
def purl_for(pkg):
    return f"pkg:cargo/{pkg['name']}@{pkg['version']}"

cdx_components = []
bom_ref_by_id = {}
for pkg in selected_pkgs:
    bom_ref = purl_for(pkg)
    bom_ref_by_id[pkg["id"]] = bom_ref
    lic = normalize_license(pkg)
    comp = {
        "type": "library",
        "bom-ref": bom_ref,
        "name": pkg["name"],
        "version": pkg["version"],
        "purl": bom_ref,
        "licenses": [{"expression": lic}],
    }
    csum = lock_checksums.get((pkg["name"], pkg["version"]))
    if csum:
        comp["hashes"] = [{"alg": "SHA-256", "content": csum}]
    cdx_components.append(comp)

root_bom_ref = f"pkg:generic/{artifact_name}@{artifact_version}"
cdx_dependencies = [
    {
        "ref": root_bom_ref,
        "dependsOn": sorted({bom_ref_by_id[p["id"]] for p in selected_pkgs}),
    }
]
for pkg in selected_pkgs:
    node = resolve_nodes.get(pkg["id"])
    deps = []
    if node:
        for d in node.get("deps", []):
            if d["pkg"] in bom_ref_by_id:
                deps.append(bom_ref_by_id[d["pkg"]])
    cdx_dependencies.append(
        {
            "ref": bom_ref_by_id[pkg["id"]],
            "dependsOn": sorted(set(deps)),
        }
    )

cdx_doc = {
    "$schema": "http://cyclonedx.org/schema/bom-1.5.schema.json",
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "version": 1,
    "metadata": {
        "timestamp": created_iso,
        "tools": [
            {
                "vendor": "Arkhe",
                "name": "arkhe-sbom-generator",
                "version": "2.0.0",
            }
        ],
        "component": {
            "type": "application",
            "bom-ref": root_bom_ref,
            "name": artifact_name,
            "version": artifact_version,
            "licenses": [{"expression": root_license}],
            "hashes": [{"alg": "SHA-256", "content": artifact_sha256}],
        },
    },
    "components": cdx_components,
    "dependencies": cdx_dependencies,
}

spdx_file = os.path.join(output_dir, f"{basename}.spdx.json")
cdx_file = os.path.join(output_dir, f"{basename}.cdx.json")

with open(spdx_file, "w", encoding="utf-8") as f:
    f.write(spdx_json)
with open(cdx_file, "w", encoding="utf-8") as f:
    json.dump(cdx_doc, f, indent=2)
    f.write("\n")

print(
    f"Generated deterministic SBOMs in {output_dir}: "
    f"{os.path.basename(spdx_file)} ({len(spdx_packages)} SPDX packages, {len(spdx_json.encode('utf-8'))} bytes), "
    f"{os.path.basename(cdx_file)} ({len(cdx_components)} CycloneDX components), "
    f"artifact SHA-256={artifact_sha256}"
)
PY
