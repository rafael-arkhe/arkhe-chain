#!/usr/bin/env bash
set -euo pipefail

# Standard Rust SPDX-2.3, CycloneDX 1.5 SBOM and AIBOM (A1/GOV3) generator for rafael-arkhe/arkhe-chain.
# Usage: scripts/generate-sbom.sh [--aibom-only] [OUTPUT_DIR] [ARTIFACT_PATH] [PROJECT_DIR] [BASENAME]
#
# - Enforces strict license compliance via `cargo deny --locked check licenses`
#   (fails closed on any missing or unapproved crate license).
# - Generates complete, untruncated SPDX-2.3 and CycloneDX 1.5 inventories via
#   pinned standard Rust SBOM tooling (`cargo-sbom`).
# - Emits AIBOM artifact (`${BASENAME}.aibom.json`) and embeds AIBOM references in
#   SPDX-2.3 / CycloneDX 1.5 listing each pinned model/tokenizer/dataset (`model_id`,
#   `hf_commit_sha`, `weights_sha256`, `policy_epoch`, `safety_plane_epoch`,
#   `signature_ref`) verifiable offline by `H5 -> V2` (Ring 0-6 v7).
# - Binds the real SHA-256 digest of ARTIFACT_PATH onto the described SPDX-2.3
#   root package without truncating packages or fabricating missing licenses.
# - Fails closed if the total SPDX package count exceeds MAX_SPDX_PACKAGES (4096).
#
# Pinned CI binary digests (Linux x86_64):
# - cargo-sbom v0.10.0: sha256=860a50d3e009c72fefc12506869cc11ea34d240c65da65cda2c491ed2aaa34f3
# - cargo-deny 0.20.2:  sha256=9f12ed4c49936e09b48bf862b595cde2fe64fcbd9d74dfacac6131ca824c8d5f

AIBOM_ONLY="${ARKHE_AIBOM_ONLY:-0}"
if [[ "${1:-}" == "--aibom-only" ]]; then
  AIBOM_ONLY="1"
  shift
fi

OUTPUT_DIR="${1:-dist/sbom}"
ARTIFACT_PATH="${2:-Cargo.lock}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
PROJECT_DIR="${3:-$REPO_ROOT}"
BASENAME="${4:-arkhe-os}"
DENY_CONFIG="${ARKHE_DENY_CONFIG:-$REPO_ROOT/deny.toml}"
AIBOM_PINS_FILE="${ARKHE_AIBOM_PINS_FILE:-}"
AIBOM_V0_ANCHOR="${ARKHE_AIBOM_V0_ANCHOR:-}"
AIBOM_SIGNATURE_REF="${ARKHE_AIBOM_SIGNATURE_REF:-}"
AIBOM_FS_STATE="${ARKHE_AIBOM_FS_STATE:-consumed}"

mkdir -p "$OUTPUT_DIR"

SPDX_FILE="$OUTPUT_DIR/${BASENAME}.spdx.json"
CYCLONEDX_FILE="$OUTPUT_DIR/${BASENAME}.cdx.json"
AIBOM_FILE="$OUTPUT_DIR/${BASENAME}.aibom.json"
PYTHON_BIN="$(command -v python3 || command -v python)"

if [[ "$AIBOM_ONLY" != "1" ]]; then
  if ! command -v cargo-deny >/dev/null 2>&1; then
    echo "ERROR: cargo-deny is required (pinned 0.20.2) to validate crate licenses fail-closed." >&2
    exit 1
  fi

  if ! command -v cargo-sbom >/dev/null 2>&1; then
    echo "ERROR: cargo-sbom is required (pinned v0.10.0) to emit standard SPDX-2.3 and CycloneDX 1.5 SBOMs." >&2
    exit 1
  fi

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
else
  RAW_SPDX=""
fi

# 3. Emit AIBOM (A1/GOV3, Ring 0-6 v7) and (in full mode) bind the target artifact's
#    real SHA-256 digest onto SPDX-2.3 / CycloneDX 1.5 without truncation or fabrication.
"$PYTHON_BIN" - \
  "$REPO_ROOT" "$ARTIFACT_PATH" "$RAW_SPDX" "$SPDX_FILE" "$CYCLONEDX_FILE" \
  "$AIBOM_FILE" "$AIBOM_ONLY" "$AIBOM_PINS_FILE" "$AIBOM_V0_ANCHOR" \
  "$AIBOM_SIGNATURE_REF" "$AIBOM_FS_STATE" <<'PY'
import hashlib
import json
import re
import sys
from pathlib import Path

repo_root = Path(sys.argv[1]).resolve()
artifact_arg = Path(sys.argv[2])
raw_spdx_arg = sys.argv[3]
spdx_file = Path(sys.argv[4])
cdx_file = Path(sys.argv[5])
aibom_file = Path(sys.argv[6])
aibom_only = sys.argv[7] == "1"
aibom_pins_arg = sys.argv[8].strip()
aibom_v0_anchor = sys.argv[9].strip().lower()
aibom_sig_ref = sys.argv[10].strip()
aibom_fs_state = sys.argv[11].strip() or "consumed"

ALLOWED_AI_ARTIFACT_KINDS = {"model", "tokenizer", "dataset", "engine"}
FORBIDDEN_MUTABLE_ALIASES = {
    "latest", "current", "stable", "prod", "production",
    "default", "canary", "staging", "head", "main", "master",
}
RING0_MTACE_TARGETS = ["H4", "FS"]
RING0_FS_STATES = {"in-flight", "consumed"}
RING0_FS_ESCALATION_CHAIN = ["FS", "R6", "H5", "L5", "V1"]
GOV2_TARGETS = ["TW4", "TW5"]
RING6_CANONICAL_ESCALATION_PATH = "L4 -> RING 6 (R1-R9)"
RING6_REQUIRED_STAGES = ["R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8", "R9"]


def canonical_json_bytes(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def require_non_zero_hex(val: object, field: str, length: int) -> str:
    if not isinstance(val, str):
        raise SystemExit(f"ERROR: AIBOM field '{field}' must be a {length}-char hex string")
    cleaned = val.strip().lower()
    if cleaned.startswith("0x") and length == 64:
        cleaned = cleaned[2:]
    if len(cleaned) != length or not re.fullmatch(r"[0-9a-f]+", cleaned) or cleaned == "0" * length:
        raise SystemExit(f"ERROR: AIBOM field '{field}' must be non-zero {length}-char lowercase hex, got {val!r}")
    return cleaned


def validate_ai_pin(raw: object) -> dict:
    if not isinstance(raw, dict):
        raise SystemExit("ERROR: AIBOM pin entry must be a JSON object")
    model_id = str(raw.get("model_id") or "").strip()
    if not model_id or model_id.lower() in FORBIDDEN_MUTABLE_ALIASES:
        raise SystemExit(f"ERROR: AIBOM pin has missing or mutable model_id={model_id!r}")
    hf_commit_sha = require_non_zero_hex(raw.get("hf_commit_sha"), "hf_commit_sha", 40)
    weights_sha256 = require_non_zero_hex(raw.get("weights_sha256"), "weights_sha256", 64)
    policy_epoch = raw.get("policy_epoch")
    safety_plane_epoch = raw.get("safety_plane_epoch")
    if isinstance(policy_epoch, bool) or not isinstance(policy_epoch, int) or policy_epoch <= 0:
        raise SystemExit(f"ERROR: AIBOM pin '{model_id}' requires policy_epoch >= 1, got {policy_epoch!r}")
    if isinstance(safety_plane_epoch, bool) or not isinstance(safety_plane_epoch, int) or safety_plane_epoch <= 0:
        raise SystemExit(f"ERROR: AIBOM pin '{model_id}' requires safety_plane_epoch >= 1, got {safety_plane_epoch!r}")
    signature_ref = str(raw.get("signature_ref") or "").strip()
    if not signature_ref:
        raise SystemExit(f"ERROR: AIBOM pin '{model_id}' missing signature_ref for offline H5 -> V2 verification")
    artifact_kind = str(raw.get("artifact_kind") or "model").strip()
    if artifact_kind not in ALLOWED_AI_ARTIFACT_KINDS:
        raise SystemExit(f"ERROR: AIBOM pin '{model_id}' has invalid artifact_kind={artifact_kind!r}")
    entry = {
        "artifact_kind": artifact_kind,
        "hf_commit_sha": hf_commit_sha,
        "model_id": model_id,
        "policy_epoch": policy_epoch,
        "safety_plane_epoch": safety_plane_epoch,
        "signature_ref": signature_ref,
        "weights_sha256": weights_sha256,
    }
    artifact_uri = raw.get("artifact_uri")
    if artifact_uri is not None:
        uri = str(artifact_uri).strip()
        uri_lower = uri.lower()
        if not uri:
            raise SystemExit(f"ERROR: AIBOM pin '{model_id}' has empty artifact_uri")
        if "/resolve/" in uri_lower and (
            any(f"/resolve/{alias}/" in uri_lower for alias in ("main", "master", "latest", "head", "stable", "prod"))
            or f"/resolve/{hf_commit_sha}/" not in uri_lower
        ):
            raise SystemExit(f"ERROR: AIBOM pin '{model_id}' has mutable or mismatched artifact_uri={uri!r}")
        entry["artifact_uri"] = uri
    return entry


if aibom_fs_state not in RING0_FS_STATES:
    raise SystemExit(f"ERROR: ARKHE_AIBOM_FS_STATE must be in {sorted(RING0_FS_STATES)}, got {aibom_fs_state!r}")

aibom_artifacts: list[dict] = []
if aibom_pins_arg:
    pins_path = Path(aibom_pins_arg)
    if not pins_path.is_file():
        raise SystemExit(f"ERROR: ARKHE_AIBOM_PINS_FILE not found: {aibom_pins_arg}")
    raw_pins_data = json.loads(pins_path.read_text(encoding="utf-8"))
    if isinstance(raw_pins_data, dict):
        raw_list = raw_pins_data.get("artifacts")
        if not aibom_v0_anchor and isinstance(raw_pins_data.get("v0_formal_anchor_digest"), str):
            aibom_v0_anchor = raw_pins_data["v0_formal_anchor_digest"].strip().lower()
        if not aibom_sig_ref and isinstance(raw_pins_data.get("signature_ref"), str):
            aibom_sig_ref = raw_pins_data["signature_ref"].strip()
        if isinstance(raw_pins_data.get("ring0_fs_state"), str):
            aibom_fs_state = raw_pins_data["ring0_fs_state"].strip()
            if aibom_fs_state not in RING0_FS_STATES:
                raise SystemExit(f"ERROR: invalid ring0_fs_state={aibom_fs_state!r}")
    elif isinstance(raw_pins_data, list):
        raw_list = raw_pins_data
    else:
        raise SystemExit("ERROR: ARKHE_AIBOM_PINS_FILE must be a JSON object or array")
    if not isinstance(raw_list, list) or len(raw_list) == 0:
        raise SystemExit("ERROR: ARKHE_AIBOM_PINS_FILE must declare at least one pinned AI artifact")
    aibom_artifacts = [validate_ai_pin(item) for item in raw_list]
elif aibom_only:
    raise SystemExit("ERROR: --aibom-only requires ARKHE_AIBOM_PINS_FILE with pinned AI artifacts")

aibom_doc = None
aibom_digest = None
if aibom_artifacts:
    v0_anchor = require_non_zero_hex(aibom_v0_anchor, "v0_formal_anchor_digest", 64)
    if not aibom_sig_ref:
        raise SystemExit("ERROR: AIBOM requires ARKHE_AIBOM_SIGNATURE_REF or signature_ref in pins file")
    unsigned_aibom = {
        "artifacts": aibom_artifacts,
        "bom_format": "CycloneDX",
        "canonical_escalation_path": RING6_CANONICAL_ESCALATION_PATH,
        "gov2_targets": GOV2_TARGETS,
        "offline_verifier_path": "H5 -> V2",
        "ring0_fs_escalation_chain": RING0_FS_ESCALATION_CHAIN,
        "ring0_fs_state": aibom_fs_state,
        "ring0_mtace_targets": RING0_MTACE_TARGETS,
        "ring6_stages": RING6_REQUIRED_STAGES,
        "schema_version": "arkhe.aibom.v1",
        "signature_ref": aibom_sig_ref,
        "spec_version": "1.5",
        "v0_formal_anchor_digest": v0_anchor,
    }
    aibom_digest = hashlib.sha256(canonical_json_bytes(unsigned_aibom)).hexdigest()
    aibom_doc = dict(unsigned_aibom)
    aibom_doc["aibom_digest"] = aibom_digest
    aibom_doc["components"] = [
        {
            "type": "machine-learning-model" if pin["artifact_kind"] in ("model", "engine") else "data",
            "name": pin["model_id"],
            "version": pin["hf_commit_sha"],
            "hashes": [{"alg": "SHA-256", "content": pin["weights_sha256"]}],
            "properties": [
                {"name": "arkhe:aibom:artifact_kind", "value": pin["artifact_kind"]},
                {"name": "arkhe:aibom:hf_commit_sha", "value": pin["hf_commit_sha"]},
                {"name": "arkhe:aibom:policy_epoch", "value": str(pin["policy_epoch"])},
                {"name": "arkhe:aibom:safety_plane_epoch", "value": str(pin["safety_plane_epoch"])},
                {"name": "arkhe:aibom:signature_ref", "value": pin["signature_ref"]},
                {"name": "arkhe:aibom:offline_verifier", "value": "H5 -> V2"},
            ],
        }
        for pin in aibom_artifacts
    ]
    aibom_file.write_text(json.dumps(aibom_doc, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")

if aibom_only:
    print(
        f"Generated offline-verifiable AIBOM ({len(aibom_artifacts)} pinned AI artifacts, "
        f"aibom_digest={aibom_digest}) at {aibom_file}"
    )
    raise SystemExit(0)

artifact_path = artifact_arg if artifact_arg.is_absolute() else (Path.cwd() / artifact_arg)
if not artifact_path.is_file():
    artifact_path = repo_root / artifact_arg
if not artifact_path.is_file():
    raise SystemExit(f"ERROR: artifact not found: {sys.argv[2]}")

raw_spdx_path = Path(raw_spdx_arg)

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
if aibom_doc is not None:
    doc["comment"] = (
        f"AIBOM (arkhe.aibom.v1) digest={aibom_digest} artifacts={len(aibom_artifacts)} "
        f"offline_verifier=H5->V2 path={RING6_CANONICAL_ESCALATION_PATH}"
    )

spdx_file.write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")

cdx_doc = json.loads(cdx_file.read_text(encoding="utf-8"))
if aibom_doc is not None:
    cdx_components = list(cdx_doc.get("components") or [])
    cdx_components.extend(aibom_doc["components"])
    cdx_doc["components"] = cdx_components
    cdx_file.write_text(json.dumps(cdx_doc, separators=(",", ":")) + "\n", encoding="utf-8")
cdx_count = len(cdx_doc.get("components") or [])

print(
    f"Generated untruncated SPDX-2.3 ({len(normalized_packages)} packages) and "
    f"CycloneDX 1.5 ({cdx_count} components) for {artifact_path.name} "
    f"(sha256={artifact_sha256}) at {spdx_file.parent}"
)
PY
