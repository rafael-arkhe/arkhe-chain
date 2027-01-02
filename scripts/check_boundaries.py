import subprocess
import sys
import tomllib
from pathlib import Path

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from cognition_dependencies import audit_cognition_graph, parse_cargo_tree_packages  # noqa: E402
from verify_federation_contract import (  # noqa: E402
    StrictJsonF01Error,
    loads_strict_json_object,
)


def check_boundaries(root: Path) -> list[str]:
    bad: list[str] = []
    cognition_crates: list[str] = []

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
        cognition_crates.append(manifest["package"]["name"])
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
        metadata: dict[str, object] | None = None
        approved: dict[str, object] | None = None
        try:
            metadata = loads_strict_json_object(raw_metadata, context="cargo metadata")
        except StrictJsonF01Error as exc:
            bad.append(f"strict-json-f01: cargo metadata ({exc.reason}): {exc}")

        try:
            approved = loads_strict_json_object(
                (root / "config/cognition-dependencies.json").read_text(encoding="utf-8"),
                context="config/cognition-dependencies.json",
            )
        except StrictJsonF01Error as exc:
            bad.append(f"strict-json-f01: config/cognition-dependencies.json ({exc.reason}): {exc}")

        if metadata is not None and approved is not None:
            active_packages: set[tuple[str, str]] = set()
            if cognition_crates:
                tree_cmd = [
                    "cargo",
                    "tree",
                    "--locked",
                    "-e",
                    "normal,build,dev",
                    "--prefix",
                    "none",
                    "--format",
                    "{p}",
                ]
                for crate_name in cognition_crates:
                    tree_cmd.extend(["-p", crate_name])
                try:
                    raw_tree = subprocess.check_output(
                        tree_cmd,
                        cwd=root,
                        stderr=subprocess.PIPE,
                        text=True,
                    )
                except subprocess.CalledProcessError as exc:
                    detail = (exc.stderr or exc.output or "").strip().splitlines()
                    summary = detail[-1] if detail else f"exit code {exc.returncode}"
                    bad.append(
                        f"lockfile-integrity: cargo tree --locked failed (exit {exc.returncode}): {summary}"
                    )
                else:
                    active_packages = parse_cargo_tree_packages(raw_tree)
                    bad.extend(
                        audit_cognition_graph(
                            metadata, approved, root, active_packages=active_packages
                        )
                    )
            else:
                bad.extend(
                    audit_cognition_graph(metadata, approved, root, active_packages=active_packages)
                )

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
