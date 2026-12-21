#!/usr/bin/env python3
"""Static CI inventory gate for #[ignore] integration tests.

Scans `#[ignore]` tests in `apps/arkhe-ask`, `evidence/arkhe-wormgraph`,
`orchestration/arkhe-runtime`, and `state/arkhe-state`, then verifies every
discovered test is either executed by a `cargo test ... --ignored` invocation
in `.github/workflows/ci.yml` or explicitly listed in ALLOWLIST with a
justification.

Uses Python standard library only so it runs in `kernel-and-contracts` without
extra dependencies.
"""

from __future__ import annotations

import argparse
import json
import re
import shlex
import sys
import tomllib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CI_WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"

SCANNED_CRATES: dict[str, Path] = {
    "arkhe-ask": Path("apps/arkhe-ask"),
    "arkhe-wormgraph": Path("evidence/arkhe-wormgraph"),
    "arkhe-runtime": Path("orchestration/arkhe-runtime"),
    "arkhe-state": Path("state/arkhe-state"),
}

# Tests intentionally excluded from CI with explicit justification.
# Key: (package_name, target_name, test_fn_name)
ALLOWLIST: dict[tuple[str, str, str], str] = {
    (
        "arkhe-ask",
        "providers",
        "azure_generate_returns_text",
    ): "Requires external Azure OpenAI credentials",
    (
        "arkhe-ask",
        "providers",
        "full_pipeline_real_llm_rejects_hallucination",
    ): "Requires external Azure OpenAI credentials",
    (
        "arkhe-kernel",
        "authenticated_dispatch",
        "benchmark_sync_baseline_vs_async_worker",
    ): "Manual sync-vs-async latency benchmark in arkhe-kernel, not a PostgreSQL integration test",
    (
        "arkhe-kernel",
        "authenticated_dispatch",
        "process_crash_child",
    ): "Subprocess fault-injection helper invoked by abrupt_process_exit_preserves_uncertainty",
    (
        "arkhe-kernel",
        "authorized_action_executor",
        "cg7_cross_process_uds_mcu_child_helper",
    ): "Subprocess helper invoked by cg7_cross_process_uds_mcu_and_multi_joint_limits",
    (
        "arkhe-kernel",
        "authorized_action_executor",
        "cross_process_kill_switch_child_helper",
    ): "Subprocess helper invoked by cross_process_kill_switch_engages_gate_zero",
    (
        "arkhe-kernel",
        "formal_predicates",
        "tdx_hardware_e2e_confidential_spdx_admitted_by_kernel",
    ): "Requires Intel TDX hardware DCAP quote and PCCS collateral unavailable in GitHub-hosted CI",
    (
        "arkhe-runtime",
        "sqlite_actor_benchmark",
        "bench_16_writers_16_readers_solana_swap_gateway",
    ): "Manual multi-threaded SQLite throughput benchmark, not a PostgreSQL integration test",
    (
        "arkhe-runtime",
        "async_dispatch_e2e",
        "postgres_concurrent_enqueue_and_work_status_e2e",
    ): "Requires dedicated PostgreSQL async dispatch harness; tracked for ci.yml postgres job wiring",
    (
        "arkhe-spdx-prover",
        "lib",
        "zk_spdx_proving_and_verification_succeeds_without_disclosing_sbom",
    ): "Full RISC Zero STARK proof generation in arkhe-spdx-prover is compute-intensive; not a PostgreSQL integration test",
    (
        "omninode-service",
        "lib",
        "bench_concurrent_route_inference_and_chain_status",
    ): "Manual concurrent routing and chain status benchmark, not a PostgreSQL integration test",
}

IGNORE_ATTR_RE = re.compile(r"^\s*#\[ignore(?:\s*=\s*\"[^\"]*\")?\s*\]\s*$")
FN_DECL_RE = re.compile(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")
CARGO_TEST_RE = re.compile(r"\bcargo\s+test\b[^\n]*")
PACKAGE_NAME_RE = re.compile(
    r"^\s*\[package\]\s*$(?:.*?\n)*?\s*name\s*=\s*\"([^\"]+)\"",
    re.MULTILINE,
)


def _read_package_name(cargo_toml: Path) -> str | None:
    """Extract [package].name from a crate Cargo.toml using tomllib."""
    text = cargo_toml.read_text(encoding="utf-8")
    try:
        data = tomllib.loads(text)
        pkg = data.get("package")
        if isinstance(pkg, dict) and isinstance(pkg.get("name"), str):
            return pkg["name"]
        return None
    except tomllib.TOMLDecodeError:
        match = PACKAGE_NAME_RE.search(text)
        return match.group(1) if match else None


WORKSPACE_MANIFESTS: tuple[Path, ...] = (
    Path("Cargo.toml"),
    Path("packaging/core/Cargo.toml"),
    Path("prover/Cargo.toml"),
)


def _discover_workspace_roots(repo_root: Path) -> list[Path]:
    """Return root workspace, standard manifests, and any Cargo workspaces in config/architecture.json."""
    workspace_roots: list[Path] = []
    seen: set[Path] = set()
    for rel_manifest in WORKSPACE_MANIFESTS:
        ws_dir = rel_manifest.parent
        if ws_dir not in seen and (repo_root / rel_manifest).is_file():
            seen.add(ws_dir)
            workspace_roots.append(ws_dir)
    arch_file = repo_root / "config" / "architecture.json"
    if arch_file.is_file():
        try:
            arch = json.loads(arch_file.read_text(encoding="utf-8"))
            for item in arch.get("independent_workspaces", []):
                rel = item.get("path", "")
                if not rel:
                    continue
                ws_dir = Path(rel)
                if ws_dir not in seen and (repo_root / ws_dir / "Cargo.toml").is_file():
                    seen.add(ws_dir)
                    workspace_roots.append(ws_dir)
        except (OSError, json.JSONDecodeError):
            pass
    return workspace_roots


def discover_workspace_crates(repo_root: Path = ROOT) -> list[tuple[str, Path]]:
    """Parse [workspace].members from root and registered independent workspaces."""
    crates: list[tuple[str, Path]] = []
    seen_paths: set[Path] = set()

    resolved_root = repo_root.resolve()
    for ws_rel in _discover_workspace_roots(repo_root):
        ws_manifest = repo_root / ws_rel / "Cargo.toml"
        if not ws_manifest.is_file():
            continue
        try:
            data = tomllib.loads(ws_manifest.read_text(encoding="utf-8"))
        except tomllib.TOMLDecodeError:
            continue
        members = data.get("workspace", {}).get("members", [])
        if not members:
            continue
        for member in members:
            raw_path = (ws_rel / Path(member)) if ws_rel != Path(".") else Path(member)
            resolved_member = (repo_root / raw_path).resolve()
            try:
                rel_path = resolved_member.relative_to(resolved_root)
            except ValueError:
                rel_path = raw_path
            if rel_path in seen_paths:
                continue
            seen_paths.add(rel_path)
            manifest = repo_root / rel_path / "Cargo.toml"
            if not manifest.is_file():
                continue
            package_name = _read_package_name(manifest)
            if package_name is None:
                continue
            crates.append((package_name, rel_path))

    return sorted(crates, key=lambda item: (item[0], item[1].as_posix()))


@dataclass(frozen=True)
class IgnoredTest:
    package: str
    target: str
    function: str
    rel_path: str
    line: int

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.package, self.target, self.function)


@dataclass(frozen=True)
class CiInvocation:
    package: str
    targets: tuple[str, ...]
    skipped_tests: frozenset[str]
    runs_ignored: bool
    raw_command: str


def _normalize_crates(
    repo_root: Path,
    crates: Mapping[str, Path] | Iterable[tuple[str, Path]] | None,
) -> list[tuple[str, Path]]:
    if crates is None:
        return discover_workspace_crates(repo_root)
    if isinstance(crates, Mapping):
        return sorted(crates.items(), key=lambda item: (item[0], item[1].as_posix()))
    return sorted(crates, key=lambda item: (item[0], item[1].as_posix()))


def discover_ignored_tests(
    repo_root: Path = ROOT,
    crates: Mapping[str, Path] | Iterable[tuple[str, Path]] | None = None,
) -> list[IgnoredTest]:
    """Find all #[ignore] test functions across the workspace crates."""
    crates_list = _normalize_crates(repo_root, crates)
    discovered: list[IgnoredTest] = []

    for package, rel_crate_dir in crates_list:
        crate_dir = repo_root / rel_crate_dir
        if not crate_dir.is_dir():
            continue

        rs_files: list[tuple[str, Path]] = []
        tests_dir = crate_dir / "tests"
        if tests_dir.is_dir():
            for path in sorted(tests_dir.rglob("*.rs")):
                # Integration test target name is the top-level file stem under tests/
                rel_to_tests = path.relative_to(tests_dir)
                target = rel_to_tests.parts[0]
                if target.endswith(".rs"):
                    target = target[:-3]
                rs_files.append((target, path))

        src_dir = crate_dir / "src"
        if src_dir.is_dir():
            for path in sorted(src_dir.rglob("*.rs")):
                rs_files.append(("lib", path))

        for target, path in rs_files:
            lines = path.read_text(encoding="utf-8").splitlines()
            for idx, line in enumerate(lines):
                if not IGNORE_ATTR_RE.match(line):
                    continue
                fn_name = None
                for lookahead in range(idx + 1, min(idx + 12, len(lines))):
                    match = FN_DECL_RE.search(lines[lookahead])
                    if match:
                        fn_name = match.group(1)
                        break
                if fn_name is None:
                    raise RuntimeError(
                        f"Found #[ignore] without following fn declaration at "
                        f"{path.relative_to(repo_root)}:{idx + 1}"
                    )
                discovered.append(
                    IgnoredTest(
                        package=package,
                        target=target,
                        function=fn_name,
                        rel_path=path.relative_to(repo_root).as_posix(),
                        line=idx + 1,
                    )
                )

    return discovered


def parse_ci_cargo_test_invocations(workflow_text: str) -> list[CiInvocation]:
    """Extract `cargo test` commands from a GitHub Actions workflow file."""
    # Join shell line continuations (`\` at end of line) and strip comments.
    normalized_lines: list[str] = []
    pending = ""
    for raw_line in workflow_text.splitlines():
        stripped = raw_line.strip()
        if stripped.startswith("#"):
            if pending:
                normalized_lines.append(pending)
                pending = ""
            continue
        if pending:
            combined = f"{pending} {stripped}"
        else:
            combined = stripped
        if combined.endswith("\\"):
            pending = combined[:-1].rstrip()
        else:
            normalized_lines.append(combined)
            pending = ""
    if pending:
        normalized_lines.append(pending)

    invocations: list[CiInvocation] = []
    for line in normalized_lines:
        for match in CARGO_TEST_RE.finditer(line):
            raw_cmd = match.group(0)
            try:
                tokens = shlex.split(raw_cmd)
            except ValueError:
                tokens = raw_cmd.split()

            if len(tokens) < 2 or tokens[0] != "cargo" or tokens[1] != "test":
                continue

            cargo_args = tokens[2:]
            test_bin_args: list[str] = []
            if "--" in cargo_args:
                sep = cargo_args.index("--")
                test_bin_args = cargo_args[sep + 1 :]
                cargo_args = cargo_args[:sep]

            package: str | None = None
            targets: list[str] = []
            i = 0
            while i < len(cargo_args):
                tok = cargo_args[i]
                if tok in ("-p", "--package") and i + 1 < len(cargo_args):
                    package = cargo_args[i + 1]
                    i += 2
                elif tok.startswith("--package="):
                    package = tok.split("=", 1)[1]
                    i += 1
                elif tok == "--test" and i + 1 < len(cargo_args):
                    targets.append(cargo_args[i + 1])
                    i += 2
                elif tok.startswith("--test="):
                    targets.append(tok.split("=", 1)[1])
                    i += 1
                else:
                    i += 1

            runs_ignored = False
            skipped: set[str] = set()
            j = 0
            while j < len(test_bin_args):
                tok = test_bin_args[j]
                if tok in ("--ignored", "--include-ignored"):
                    runs_ignored = True
                    j += 1
                elif tok == "--skip" and j + 1 < len(test_bin_args):
                    skipped.add(test_bin_args[j + 1])
                    j += 2
                elif tok.startswith("--skip="):
                    skipped.add(tok.split("=", 1)[1])
                    j += 1
                else:
                    j += 1

            if package is not None and runs_ignored:
                invocations.append(
                    CiInvocation(
                        package=package,
                        targets=tuple(targets),
                        skipped_tests=frozenset(skipped),
                        runs_ignored=runs_ignored,
                        raw_command=raw_cmd,
                    )
                )

    return invocations


def is_test_covered_by_ci(
    test: IgnoredTest,
    invocations: list[CiInvocation],
) -> bool:
    """Return True if at least one CI invocation runs this ignored test."""
    for inv in invocations:
        if not inv.runs_ignored or inv.package != test.package:
            continue
        if inv.targets and test.target not in inv.targets:
            continue
        if any(skip == test.function or skip in test.function for skip in inv.skipped_tests):
            continue
        return True
    return False


def evaluate_inventory(
    repo_root: Path = ROOT,
    workflow_path: Path = DEFAULT_CI_WORKFLOW,
    crates: dict[str, Path] | None = None,
    allowlist: dict[tuple[str, str, str], str] | None = None,
) -> tuple[list[IgnoredTest], list[IgnoredTest], list[IgnoredTest], list[tuple[str, str, str]]]:
    """Evaluate ignored test coverage against the CI workflow and allowlist.

    Returns (covered, allowlisted, uncovered, stale_allowlist_keys).
    """
    active_allowlist = ALLOWLIST if allowlist is None else allowlist
    discovered = discover_ignored_tests(repo_root=repo_root, crates=crates)
    workflow_text = workflow_path.read_text(encoding="utf-8")
    invocations = parse_ci_cargo_test_invocations(workflow_text)

    covered: list[IgnoredTest] = []
    allowlisted: list[IgnoredTest] = []
    uncovered: list[IgnoredTest] = []

    discovered_keys = {test.key for test in discovered}
    for test in discovered:
        if is_test_covered_by_ci(test, invocations):
            covered.append(test)
        elif test.key in active_allowlist and active_allowlist[test.key].strip():
            allowlisted.append(test)
        else:
            uncovered.append(test)

    stale_allowlist = sorted(key for key in active_allowlist if key not in discovered_keys)
    return covered, allowlisted, uncovered, stale_allowlist


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--workflow",
        type=Path,
        default=DEFAULT_CI_WORKFLOW,
        help="Path to the CI workflow YAML file (default: .github/workflows/ci.yml)",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=ROOT,
        help="Path to the repository root",
    )
    args = parser.parse_args(argv)

    covered, allowlisted, uncovered, stale_allowlist = evaluate_inventory(
        repo_root=args.repo_root,
        workflow_path=args.workflow,
    )

    print(
        f"CI ignored-test inventory: {len(covered)} covered in {args.workflow.name}, "
        f"{len(allowlisted)} allowlisted, {len(uncovered)} uncovered."
    )

    failed = False
    if uncovered:
        failed = True
        print("FAIL: Uncovered #[ignore] integration tests detected:", file=sys.stderr)
        for test in uncovered:
            print(
                f"  - {test.package}::{test.target}::{test.function} ({test.rel_path}:{test.line})",
                file=sys.stderr,
            )

    if stale_allowlist:
        failed = True
        print("FAIL: Stale allowlist entries not found in codebase:", file=sys.stderr)
        for pkg, target, fn in stale_allowlist:
            print(f"  - {pkg}::{target}::{fn}", file=sys.stderr)

    if failed:
        return 1

    print("PASS: All #[ignore] integration tests are covered in CI or explicitly allowlisted.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
