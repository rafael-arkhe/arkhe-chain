#!/usr/bin/env bash
set -euo pipefail

# Standard Rust SPDX-2.3 and CycloneDX 1.5 SBOM generator for rafael-arkhe/arkhe-chain.
# Usage: scripts/generate-sbom.sh [OUTPUT_DIR] [ARTIFACT_PATH] [PROJECT_DIR] [BASENAME]
#
# - Enforces strict license compliance via `cargo deny --locked check licenses`
#   (fails closed on any missing or unapproved crate license).
# - Generates complete, untruncated SPDX-2.3 and CycloneDX 1.5 inventories via
#   pinned standard Rust SBOM tooling (`cargo-sbom`).
# - Binds the real SHA-256 digest of ARTIFACT_PATH onto the described SPDX-2.3
#   root package without truncating packages or fabricating missing licenses.
# - Fails closed if the total SPDX package count exceeds MAX_SPDX_PACKAGES (4096).
#
# Pinned CI binary digests (Linux x86_64):
# - cargo-sbom v0.10.0: sha256=860a50d3e009c72fefc12506869cc11ea34d240c65da65cda2c491ed2aaa34f3
# - cargo-deny 0.20.2:  sha256=9f12ed4c49936e09b48bf862b595cde2fe64fcbd9d74dfacac6131ca824c8d5f

OUTPUT_DIR="${1:-dist/sbom}"
ARTIFACT_PATH="${2:-Cargo.lock}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
PROJECT_DIR="${3:-$REPO_ROOT}"
BASENAME="${4:-arkhe-os}"
DENY_CONFIG="${ARKHE_DENY_CONFIG:-$REPO_ROOT/deny.toml}"

if ! command -v cargo-deny >/dev/null 2>&1; then
  echo "ERROR: cargo-deny is required (pinned 0.20.2) to validate crate licenses fail-closed." >&2
  exit 1
fi

if ! command -v cargo-sbom >/dev/null 2>&1; then
  echo "ERROR: cargo-sbom is required (pinned v0.10.0) to emit standard SPDX-2.3 and CycloneDX 1.5 SBOMs." >&2
  exit 1
fi

mkdir -p "$OUTPUT_DIR"

SPDX_FILE="$OUTPUT_DIR/${BASENAME}.spdx.json"
CYCLONEDX_FILE="$OUTPUT_DIR/${BASENAME}.cdx.json"

# 1. Fail closed on any missing or unapproved crate license before emitting SBOMs.
cargo-deny --locked \
  --manifest-path "$PROJECT_DIR/Cargo.toml" \
  --config "$DENY_CONFIG" \
  check licenses

# 2. Emit complete, untruncated SPDX-2.3 and CycloneDX 1.5 SBOMs using cargo-sbom.
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

RAW_SPDX="$TMP_DIR/raw.spdx.json"
cargo-sbom --project-directory "$PROJECT_DIR" --output-format spdx_json_2_3 > "$RAW_SPDX"
cargo-sbom --project-directory "$PROJECT_DIR" --output-format cyclone_dx_json_1_5 > "$CYCLONEDX_FILE"

# 3. Bind the target artifact's real SHA-256 digest onto the single described root
#    package and enforce zero truncation and zero license fabrication.
PYTHON_BIN="$(command -v python3 || command -v python)"
"$PYTHON_BIN" - "$REPO_ROOT" "$ARTIFACT_PATH" "$RAW_SPDX" "$SPDX_FILE" "$CYCLONEDX_FILE" <<'PY'
import hashlib
import json
import re
import sys
from pathlib import Path

repo_root = Path(sys.argv[1]).resolve()
artifact_arg = Path(sys.argv[2])
artifact_path = artifact_arg if artifact_arg.is_absolute() else (Path.cwd() / artifact_arg)
if not artifact_path.is_file():
    artifact_path = repo_root / artifact_arg
if not artifact_path.is_file():
    raise SystemExit(f"ERROR: artifact not found: {sys.argv[2]}")

raw_spdx_path = Path(sys.argv[3])
spdx_file = Path(sys.argv[4])
cdx_file = Path(sys.argv[5])

h = hashlib.sha256()
with artifact_path.open("rb") as f:
    for chunk in iter(lambda: f.read(65536), b""):
        h.update(chunk)
artifact_sha256 = h.hexdigest()

doc = json.loads(raw_spdx_path.read_text(encoding="utf-8"))
if doc.get("spdxVersion") != "SPDX-2.3":
    raise SystemExit(f"ERROR: unexpected spdxVersion from cargo-sbom: {doc.get('spdxVersion')!r}")

raw_packages = doc.get("packages") or []
if not raw_packages:
    raise SystemExit("ERROR: cargo-sbom emitted zero packages")

def normalize_valid_spdx_license(raw: str | None, pkg_name: str, field: str) -> str:
    if not raw or not isinstance(raw, str):
        raise SystemExit(f"ERROR: package '{pkg_name}' is missing {field}; refusing to fabricate license")
    cleaned = raw.strip()
    if not cleaned or cleaned.upper() in ("NOASSERTION", "NONE"):
        raise SystemExit(f"ERROR: package '{pkg_name}' has invalid {field}={cleaned!r}; refusing to fabricate license")
    # Normalize legacy Cargo slash syntax ("MIT/Apache-2.0") to valid SPDX-2.3 OR.
    parts = [part.strip() for part in cleaned.split("/") if part.strip()]
    return re.sub(r"\s+", " ", " OR ".join(parts)).strip()

root_spdx_id = "SPDXRef-Package-arkhe-chain-root"
root_pkg = {
    "SPDXID": root_spdx_id,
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

MAX_SPDX_PACKAGES = 4096
seen_ids = {"SPDXRef-DOCUMENT", root_spdx_id}
normalized_packages = [root_pkg]
relationships = [
    {
        "spdxElementId": "SPDXRef-DOCUMENT",
        "relationshipType": "DESCRIBES",
        "relatedSpdxElement": root_spdx_id,
    }
]

for pkg in raw_packages:
    name = (pkg.get("name") or "").strip()
    if not name:
        raise SystemExit("ERROR: cargo-sbom emitted a package without a name")
    spdx_id = (pkg.get("SPDXID") or "").strip()
    if not spdx_id.startswith("SPDXRef-"):
        raise SystemExit(f"ERROR: package '{name}' has invalid SPDXID={spdx_id!r}")
    if spdx_id in seen_ids:
        # Disambiguate duplicate package versions/targets deterministically without dropping them.
        suffix = 2
        while f"{spdx_id}-{suffix}" in seen_ids:
            suffix += 1
        spdx_id = f"{spdx_id}-{suffix}"
    seen_ids.add(spdx_id)

    concluded = normalize_valid_spdx_license(pkg.get("licenseConcluded"), name, "licenseConcluded")
    declared = normalize_valid_spdx_license(pkg.get("licenseDeclared"), name, "licenseDeclared")

    download_loc = (pkg.get("downloadLocation") or "").strip() or "NOASSERTION"
    copyright_text = (pkg.get("copyrightText") or "").strip() or "NOASSERTION"

    entry = dict(pkg)
    entry["SPDXID"] = spdx_id
    entry["name"] = name
    entry["downloadLocation"] = download_loc
    entry["filesAnalyzed"] = False
    entry.pop("packageVerificationCode", None)
    entry["licenseConcluded"] = concluded
    entry["licenseDeclared"] = declared
    entry["copyrightText"] = copyright_text
    normalized_packages.append(entry)
    relationships.append(
        {
            "spdxElementId": root_spdx_id,
            "relationshipType": "DEPENDS_ON",
            "relatedSpdxElement": spdx_id,
        }
    )

if len(normalized_packages) > MAX_SPDX_PACKAGES:
    raise SystemExit(
        f"ERROR: emitted SPDX package count ({len(normalized_packages)}) exceeds "
        f"verifier limit ({MAX_SPDX_PACKAGES})"
    )

doc["SPDXID"] = "SPDXRef-DOCUMENT"
doc["dataLicense"] = "CC0-1.0"
doc["name"] = f"arkhe-chain-{artifact_path.name}"
if not str(doc.get("documentNamespace", "")).startswith("https://"):
    doc["documentNamespace"] = f"https://arkhe.os/spdx/arkhe-chain-{artifact_sha256[:16]}"
doc["documentDescribes"] = [root_spdx_id]
doc["packages"] = normalized_packages
doc["relationships"] = relationships + list(doc.get("relationships") or [])
doc["files"] = []
doc["snippets"] = []
doc["externalDocumentRefs"] = []

spdx_file.write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")

cdx_doc = json.loads(cdx_file.read_text(encoding="utf-8"))
cdx_count = len(cdx_doc.get("components") or [])

print(
    f"Generated untruncated SPDX-2.3 ({len(normalized_packages)} packages) and "
    f"CycloneDX 1.5 ({cdx_count} components) for {artifact_path.name} "
    f"(sha256={artifact_sha256}) at {spdx_file.parent}"
)
PY
