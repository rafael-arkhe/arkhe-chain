#!/usr/bin/env python3
"""Generate a commit-pinned E02 source and artifact manifest from the arkhe-chain submodule."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SUBMODULE_REL = "environments/arkhe-chain"
DEFAULT_SUBMODULE_REPO = "rafael-arkhe/arkhe-chain"

WASM_ARTIFACTS = (
    "verification/crates/arkhe-verify-wasm/pkg/arkhe_verify_wasm_bg.wasm",
    "apps/arkhe-intra/public/verifier/arkhe_verify_wasm_bg.wasm",
)

EVIDENCE_FILES = (
    "results.json",
    "ui-result.json",
)


def git_output(cwd: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(cwd), *args],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def build_manifest(
    repo_root: Path,
    submodule_rel: str,
    evidence_dir: Path,
) -> dict[str, object]:
    submodule_dir = repo_root / submodule_rel
    if not submodule_dir.exists():
        raise FileNotFoundError(f"Submodule directory not found: {submodule_dir}")

    arkhe_os_commit = git_output(repo_root, "rev-parse", "HEAD")
    submodule_commit = git_output(submodule_dir, "rev-parse", "HEAD")
    submodule_dirty = bool(git_output(submodule_dir, "status", "--porcelain"))

    artifacts_sha256: dict[str, str] = {}
    for rel in WASM_ARTIFACTS:
        artifact_path = submodule_dir / rel
        if artifact_path.is_file():
            artifacts_sha256[f"{submodule_rel}/{rel}"] = sha256_file(artifact_path)

    evidence_sha256: dict[str, str] = {}
    for name in EVIDENCE_FILES:
        evidence_path = evidence_dir / name
        if evidence_path.is_file():
            evidence_sha256[name] = sha256_file(evidence_path)

    return {
        "schema_version": "2.0.0",
        "scope": (
            "Commit-pinned E02 audit manifest generated from the arkhe-chain "
            "Git submodule and CI-produced verification artifacts."
        ),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "arkhe_os_commit": arkhe_os_commit,
        "submodule": {
            "path": submodule_rel,
            "repository": DEFAULT_SUBMODULE_REPO,
            "commit": submodule_commit,
            "dirty": submodule_dirty,
        },
        "artifacts_sha256": artifacts_sha256,
        "evidence_sha256": evidence_sha256,
        "provider": {
            key: os.environ.get(key)
            for key in ("GITHUB_REPOSITORY", "GITHUB_SHA", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT")
            if os.environ.get(key)
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--submodule",
        default=DEFAULT_SUBMODULE_REL,
        help=f"Submodule path relative to arkhe-os root (default: {DEFAULT_SUBMODULE_REL}).",
    )
    parser.add_argument(
        "--evidence-dir",
        default=os.environ.get("ARKHE_E02_EVIDENCE_DIR"),
        help="Directory containing E02 CI evidence outputs (default: $ARKHE_E02_EVIDENCE_DIR).",
    )
    parser.add_argument(
        "--output",
        help="Destination path for SOURCE-MANIFEST.json (default: <evidence-dir>/SOURCE-MANIFEST.json).",
    )
    args = parser.parse_args()

    evidence_dir = (
        Path(args.evidence_dir).resolve()
        if args.evidence_dir
        else (REPO_ROOT / "output/ci-e02").resolve()
    )
    evidence_dir.mkdir(parents=True, exist_ok=True)
    output_path = Path(args.output).resolve() if args.output else evidence_dir / "SOURCE-MANIFEST.json"

    manifest = build_manifest(REPO_ROOT, args.submodule, evidence_dir)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"Generated E02 source manifest at {output_path} (submodule {manifest['submodule']['commit']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
