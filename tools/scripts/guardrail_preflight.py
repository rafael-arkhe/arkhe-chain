#!/usr/bin/env python3
"""Unified fast local preflight gate for rafael-arkhe/arkhe-chain.

Validates every tracked Cargo.toml with Python 3.12+ stdlib `tomllib` (exact
file and line errors on duplicate keys or syntax errors) and runs all fast
Python repository guardrails in a single command.

Uses only the Python 3.10+ standard library.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_SCRIPTS_DIR = str(ROOT / "scripts")
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from check_harness_manifest import check_harness_manifest  # noqa: E402

TOML_ERR_LINE_RE = re.compile(r"\(at line (\d+)")
CI_PYTHON_GUARDRAIL_RE = re.compile(
    r"\bpython3?\s+((?:tools/scripts|scripts(?:/ci)?)/(?:check_[A-Za-z0-9_]+\.py|[A-Za-z0-9_]+_guard\.py))\b([^\n]*)"
)
CI_PARITY_DYNAMIC_TOKENS: tuple[str, ...] = (
    "$",
    "${{",
    "/tmp/",
    "--output",
    "--emit-matrix",
    "--base",
    "--behavioral-report",
    "--nightly-report",
)


@dataclass(frozen=True)
class CiParityViolation:
    """Violação de paridade CI-para-local espelhando a regra `[ci-parity]` do hub."""

    file: str
    line: int
    script: str
    target: str
    message: str
    category: str = "ci-parity"

    def format_annotation(self) -> str:
        return f"::error file={self.file},line={self.line}::[{self.category}] {self.message}"


def _strip_yaml_scalar(raw: str) -> str:
    text = raw.strip()
    if not text:
        return ""
    if text[0] in {"'", '"'}:
        quote = text[0]
        end_idx = text.find(quote, 1)
        if end_idx != -1:
            return text[1:end_idx]
    if " #" in text:
        text = text.split(" #", 1)[0].strip()
    elif text.startswith("#"):
        return ""
    return text.strip("'\"")


def _join_continued_lines(text: str) -> list[tuple[int, str]]:
    """Une continuações de linha shell (`\\`) preservando o número de linha inicial (1-based)."""
    joined: list[tuple[int, str]] = []
    pending = ""
    pending_line = 0

    for idx, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if stripped.startswith("#"):
            if pending:
                joined.append((pending_line, pending))
                pending = ""
                pending_line = 0
            continue
        if pending:
            combined = f"{pending} {stripped}"
        else:
            combined = stripped
            pending_line = idx
        if combined.endswith("\\"):
            pending = combined[:-1].rstrip()
        else:
            joined.append((pending_line, combined))
            pending = ""
            pending_line = 0

    if pending:
        joined.append((pending_line, pending))
    return joined


def discover_ci_python_guardrails(
    repo_root: Path,
    workflows_rel: str = ".github/workflows",
) -> dict[str, tuple[str, int]]:
    """Descobre scripts Python rápidos de guardrail invocados em `.github/workflows/*.yml`."""
    workflows_dir = repo_root / workflows_rel
    discovered: dict[str, tuple[str, int]] = {}
    if not workflows_dir.is_dir():
        return discovered

    for wf_path in sorted(workflows_dir.glob("*.y*ml")):
        if wf_path.suffix not in {".yml", ".yaml"}:
            continue
        wf_rel = wf_path.relative_to(repo_root).as_posix()
        text = wf_path.read_text(encoding="utf-8")
        for line_no, cmd_line in _join_continued_lines(text):
            for match in CI_PYTHON_GUARDRAIL_RE.finditer(cmd_line):
                script_rel = match.group(1)
                rest = match.group(2)
                if not (repo_root / script_rel).is_file():
                    continue
                if any(token in rest for token in CI_PARITY_DYNAMIC_TOKENS):
                    continue
                discovered.setdefault(script_rel, (wf_rel, line_no))

    return discovered


def _extract_precommit_entries(precommit_path: Path) -> list[str]:
    entries: list[str] = []
    if not precommit_path.is_file():
        return entries
    for raw_line in precommit_path.read_text(encoding="utf-8").splitlines():
        stripped = raw_line.strip()
        if stripped.startswith("entry:"):
            entries.append(_strip_yaml_scalar(stripped[len("entry:") :]))
    return entries


def check_precommit_hook_uniqueness(
    repo_root: Path,
    *,
    precommit_rel: str = ".pre-commit-config.yaml",
) -> list[CiParityViolation]:
    """Verifica unicidade de `id` de hooks em `.pre-commit-config.yaml` (regra `[precommit]`)."""
    violations: list[CiParityViolation] = []
    precommit_path = repo_root / precommit_rel
    if not precommit_path.is_file():
        return violations

    has_repos_root = False
    in_hooks = False
    in_repo = False
    repo_indent: int | None = None
    seen_hook_ids: dict[str, int] = {}

    for idx, raw_line in enumerate(
        precommit_path.read_text(encoding="utf-8").splitlines(), start=1
    ):
        if "\t" in raw_line:
            continue

        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if indent == 0:
            in_hooks = False
            in_repo = False
            repo_indent = None
            if stripped.startswith("repos:"):
                has_repos_root = True
            continue

        if not has_repos_root:
            continue

        if stripped.startswith("- repo:"):
            in_repo = True
            repo_indent = indent
            in_hooks = False
            continue

        if not in_repo or repo_indent is None:
            continue

        if indent <= repo_indent and not stripped.startswith("- "):
            in_hooks = False

        if not in_hooks:
            if stripped.startswith("hooks:"):
                in_hooks = True
            continue

        if stripped.startswith("- id:"):
            hook_id = _strip_yaml_scalar(stripped[len("- id:") :])
            if not hook_id:
                continue
            if hook_id in seen_hook_ids:
                violations.append(
                    CiParityViolation(
                        file=precommit_rel,
                        line=idx,
                        script=hook_id,
                        target=precommit_rel,
                        message=(
                            f"Hook duplicado '{hook_id}' "
                            f"(já declarado na linha {seen_hook_ids[hook_id]})."
                        ),
                        category="precommit",
                    )
                )
            else:
                seen_hook_ids[hook_id] = idx

    return violations


def check_ci_guardrail_parity(
    repo_root: Path,
    *,
    workflows_rel: str = ".github/workflows",
    precommit_rel: str = ".pre-commit-config.yaml",
    agents_rel: str = "AGENTS.md",
) -> list[CiParityViolation]:
    """Verifica paridade `[ci-parity]` entre workflows de CI, `.pre-commit-config.yaml` e `AGENTS.md`."""
    violations: list[CiParityViolation] = []
    ci_scripts = discover_ci_python_guardrails(repo_root, workflows_rel)
    if not ci_scripts:
        return violations

    precommit_entries = _extract_precommit_entries(repo_root / precommit_rel)
    agents_path = repo_root / agents_rel
    agents_text = agents_path.read_text(encoding="utf-8") if agents_path.is_file() else ""

    for script_rel, (wf_rel, wf_line) in sorted(ci_scripts.items()):
        in_precommit = any(script_rel in entry for entry in precommit_entries)
        if not in_precommit:
            violations.append(
                CiParityViolation(
                    file=wf_rel,
                    line=wf_line,
                    script=script_rel,
                    target=precommit_rel,
                    message=(
                        f"Guardrail Python de CI '{script_rel}' não está registrado em "
                        f"'{precommit_rel}'."
                    ),
                )
            )

        if script_rel not in agents_text:
            violations.append(
                CiParityViolation(
                    file=wf_rel,
                    line=wf_line,
                    script=script_rel,
                    target=agents_rel,
                    message=(
                        f"Guardrail Python de CI '{script_rel}' não está documentado em "
                        f"'{agents_rel}'."
                    ),
                )
            )

    return violations


def check_apps_lint_precommit_coverage(
    repo_root: Path,
    *,
    apps_rel: str = "apps",
    precommit_rel: str = ".pre-commit-config.yaml",
) -> list[CiParityViolation]:
    """Verifica que todo `apps/*/package.json` com script `lint` possui entrada em `.pre-commit-config.yaml`."""
    violations: list[CiParityViolation] = []
    apps_dir = repo_root / apps_rel
    if not apps_dir.is_dir():
        return violations

    precommit_entries = _extract_precommit_entries(repo_root / precommit_rel)

    for pkg_path in sorted(apps_dir.glob("*/package.json")):
        if not pkg_path.is_file():
            continue
        try:
            payload = json.loads(pkg_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(payload, dict):
            continue
        scripts = payload.get("scripts")
        if not isinstance(scripts, dict):
            continue
        lint_cmd = scripts.get("lint")
        if not isinstance(lint_cmd, str) or not lint_cmd.strip():
            continue

        rel_pkg = pkg_path.relative_to(repo_root).as_posix()
        rel_dir = pkg_path.parent.relative_to(repo_root).as_posix()
        pkg_name = payload.get("name")
        pkg_name_str = pkg_name.strip() if isinstance(pkg_name, str) else ""

        has_precommit = any(
            (rel_dir in entry or (bool(pkg_name_str) and pkg_name_str in entry))
            and ("lint" in entry or "biome" in entry)
            for entry in precommit_entries
        )
        if not has_precommit:
            violations.append(
                CiParityViolation(
                    file=rel_pkg,
                    line=1,
                    script="lint",
                    target=precommit_rel,
                    message=(
                        f"Script 'lint' em '{rel_pkg}' não está registrado em '{precommit_rel}'."
                    ),
                    category="lint-coverage",
                )
            )

    return violations


RUFF_UP017_CMD: list[str] = [
    "ruff",
    "check",
    "--isolated",
    "--target-version",
    "py311",
    "--select",
    "UP017",
    "--exclude",
    "python/packages/catedral-os",
    "--exclude",
    "**/upstream/**",
    "--exclude",
    "**/*.snapshot.py",
    "--exclude",
    "packaging/skills/claims-ledger-workspace",
    "--exclude",
    "scripts/orch_m1_m4_recovery_v0617.py",
    "--exclude",
    "scripts/test_v0617_homologation_supplement_*.py",
    "--exclude",
    "*.ipynb",
    "scripts",
    "python",
    "integrations",
    "verification",
    "apps",
    "eval",
    "kernel",
    "packaging",
    "work",
]


PREFLIGHT_STEPS: list[tuple[str, list[str]]] = [
    ("architecture", [sys.executable, "scripts/check_architecture.py"]),
    (
        "architecture-registry",
        [
            sys.executable,
            "scripts/check_architecture_registry.py",
            "--repo",
            "rafael-arkhe/arkhe-chain",
        ],
    ),
    ("cognition-boundaries", [sys.executable, "scripts/check_boundaries.py"]),
    ("release-gates", [sys.executable, "scripts/check_release_gates.py", "--check"]),
    (
        "unified-release-manifest",
        [sys.executable, "scripts/unified_release_packaging.py", "--check"],
    ),
    ("eu-ai-act-gpai", [sys.executable, "scripts/check_eu_ai_act_gpai.py", "--check"]),
    ("nist-ai-rmf-matrix", [sys.executable, "scripts/check_nist_ai_rmf_matrix.py"]),
    ("telemetry-deps", [sys.executable, "scripts/check_telemetry_deps.py"]),
    ("ci-ignored-tests", [sys.executable, "scripts/check_ci_ignored_tests.py"]),
    ("repo-hygiene", [sys.executable, "tools/scripts/check_repo_hygiene.py"]),
    ("pt-br-locale", [sys.executable, "scripts/check_pt_br_locale.py"]),
    ("evm-artifacts", [sys.executable, "scripts/check_evm_artifacts.py"]),
    (
        "docs-i18n-parity",
        [sys.executable, "scripts/check_docs_i18n_parity.py", "--mode", "warn"],
    ),
    ("ruff-up017", RUFF_UP017_CMD),
]


def validate_cargo_tomls(root: Path) -> int:
    proc = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z"],
        capture_output=True,
        check=True,
    )
    manifests = sorted(
        p.decode("utf-8")
        for p in proc.stdout.split(b"\0")
        if p and Path(p.decode("utf-8")).name == "Cargo.toml"
    )
    errors = 0
    for rel in manifests:
        full = root / rel
        if not full.is_file():
            continue
        try:
            tomllib.loads(full.read_text(encoding="utf-8"))
        except tomllib.TOMLDecodeError as exc:
            match = TOML_ERR_LINE_RE.search(str(exc))
            line_no = int(match.group(1)) if match else 1
            print(
                f"::error file={rel},line={line_no}::[toml-preflight] {exc}",
                file=sys.stderr,
            )
            errors += 1
    if errors:
        print(
            f"FAIL: toml-preflight found {errors} invalid Cargo.toml manifest(s).",
            file=sys.stderr,
        )
        return 1
    print(f"ok: toml-preflight validated {len(manifests)} Cargo.toml manifest(s).")
    return 0


def validate_ci_guardrail_parity(root: Path) -> int:
    violations = (
        check_ci_guardrail_parity(root)
        + check_precommit_hook_uniqueness(root)
        + check_apps_lint_precommit_coverage(root)
    )
    if violations:
        for violation in violations:
            print(violation.format_annotation(), file=sys.stderr)
        print(
            f"FAIL: ci-parity found {len(violations)} violation(s).",
            file=sys.stderr,
        )
        return 1
    discovered = discover_ci_python_guardrails(root)
    print(f"ok: ci-parity validated {len(discovered)} CI Python guardrail script(s).")
    return 0


def validate_harness_manifest(root: Path) -> int:
    violations = check_harness_manifest(root)
    if violations:
        for violation in violations:
            print(violation.format_annotation(), file=sys.stderr)
        print(
            f"FAIL: harness-manifest found {len(violations)} violation(s).",
            file=sys.stderr,
        )
        return 1
    print("ok: harness-manifest validated AGENTS.md budget and pinned prompt/skill digests.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Unified fast local preflight gate for rafael-arkhe/arkhe-chain."
    )
    parser.add_argument(
        "--root",
        default=str(ROOT),
        help="Repository root path (defaults to current repository root).",
    )
    parser.add_argument(
        "--only-ci-parity",
        action="store_true",
        help="Run only the local [ci-parity] check and exit.",
    )
    parser.add_argument(
        "--only-harness-manifest",
        action="store_true",
        help="Run only the static [harness-manifest] check and exit.",
    )
    args = parser.parse_args(argv)
    root = Path(args.root).resolve()

    if args.only_ci_parity:
        print("[guardrail-preflight] running ci-parity...")
        return validate_ci_guardrail_parity(root)

    if args.only_harness_manifest:
        print("[guardrail-preflight] running harness-manifest...")
        return validate_harness_manifest(root)

    print("[guardrail-preflight] running toml-preflight...")
    if validate_cargo_tomls(root) != 0:
        return 1

    print("[guardrail-preflight] running ci-parity...")
    if validate_ci_guardrail_parity(root) != 0:
        return 1

    print("[guardrail-preflight] running harness-manifest...")
    if validate_harness_manifest(root) != 0:
        return 1

    failed: list[str] = []
    for name, cmd in PREFLIGHT_STEPS:
        print(f"[guardrail-preflight] running {name}...")
        try:
            proc = subprocess.run(cmd, cwd=root, check=False)
        except FileNotFoundError:
            print(
                f"FAIL: [{name}] executável não encontrado no PATH: {cmd[0]}",
                file=sys.stderr,
            )
            failed.append(name)
            continue
        if proc.returncode != 0:
            failed.append(name)

    if failed:
        print(
            f"FAIL: guardrail-preflight failed ({len(failed)} step(s): {', '.join(failed)}).",
            file=sys.stderr,
        )
        return 1

    print(
        f"ok: guardrail-preflight passed (toml-preflight + ci-parity + harness-manifest + {len(PREFLIGHT_STEPS)} check(s))."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
