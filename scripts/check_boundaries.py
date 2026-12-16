import json
import subprocess
from pathlib import Path

import tomllib
from cognition_dependencies import audit_cognition_graph


def check_boundaries(root: Path) -> list[str]:
    bad: list[str] = []

    workspace = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]
    for member in sorted(workspace["members"]):
        if not member.startswith("cognition/"):
            continue
        crate = root / member
        cargo = (crate / "Cargo.toml").read_text(encoding="utf-8")
        src = "\n".join(
            p.read_text(encoding="utf-8") for p in sorted((crate / "src").rglob("*.rs"))
        )
        manifest = tomllib.loads(cargo)
        if crate.name != "arkhe-cognition-sdk":
            for group in ["dependencies", "dev-dependencies", "build-dependencies"]:
                for alias, spec in manifest.get(group, {}).items():
                    package = spec.get("package", alias) if isinstance(spec, dict) else alias
                    if package == "arkhe-core":
                        bad.append(f"{crate.name}: bypasses cognition SDK through {alias}")
        if "arkhe-wormgraph" in cargo:
            bad.append(f"{crate.name}: direct WormGraph dependency")
        for token in ["SigningKey", "Keypair::sign", "ed25519_dalek::Signer"]:
            if token in src:
                bad.append(f"{crate.name}: signing capability token {token}")

    work_cargo = (root / "work/arkhe-work/Cargo.toml").read_text(encoding="utf-8")
    if "arkhe-wormgraph" in work_cargo:
        bad.append("arkhe-work: direct WormGraph dependency")

    # Inspect Cargo's resolved graph, including renamed and transitive dependencies.
    # Keep source scanning as defense in depth; it is not the authority boundary.
    try:
        raw_metadata = subprocess.check_output(
            ["cargo", "metadata", "--format-version", "1", "--locked"],
            cwd=root,
            stderr=subprocess.PIPE,
            text=True,
        )
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or exc.output or "").strip().splitlines()
        summary = detail[-1] if detail else f"exit code {exc.returncode}"
        bad.append(
            f"lockfile-integrity: cargo metadata --locked failed (exit {exc.returncode}): {summary}"
        )
    else:
        metadata = json.loads(raw_metadata)
        approved = json.loads(
            (root / "config/cognition-dependencies.json").read_text(encoding="utf-8")
        )
        bad.extend(audit_cognition_graph(metadata, approved, root))

    return bad


def main(root: Path | None = None) -> int:
    repo_root = root if root is not None else Path(__file__).resolve().parents[1]
    bad = check_boundaries(repo_root)
    if bad:
        print("\n".join("FAIL " + x for x in bad))
        return 1

    print("PASS cognition/work have no direct WormGraph dependency")
    print("PASS cognition source contains no signing capability markers")
    print("PASS resolved cognition dependency closure matches reviewed allowlist")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
