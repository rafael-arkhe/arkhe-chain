#!/usr/bin/env python3
"""Pre-merge guardrail for Cargo manifests and unresolved git conflict markers.

Validates:
1. Every Cargo.toml in the repository parses cleanly with Python 3.12+ tomllib
   (which rejects duplicate TOML keys, duplicate tables, and syntax errors).
2. Every Cargo workspace defines unique [package].name values across all
   resolved workspace members.
3. No tracked text file contains unresolved git merge conflict markers.

Uses only the Python 3.12+ standard library.
"""

from __future__ import annotations

import argparse
import fnmatch
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

SKIP_DIRS = frozenset(
    {
        ".git",
        "target",
        "node_modules",
        ".venv",
        "venv",
        ".lake",
        "dist",
        "build",
        ".next",
        "__pycache__",
        "archive",
    }
)

# Construct conflict marker patterns dynamically so this script does not contain
# literal 7-character conflict markers.
_LEFT_MARKER = "<" * 7
_MID_MARKER = "=" * 7
_BASE_MARKER = "|" * 7
_RIGHT_MARKER = ">" * 7

_CONFLICT_START_RE = re.compile(rf"^{re.escape(_LEFT_MARKER)}(?: .*)?$")
_CONFLICT_BASE_RE = re.compile(rf"^{re.escape(_BASE_MARKER)}(?: .*)?$")
_CONFLICT_MID_RE = re.compile(rf"^{re.escape(_MID_MARKER)}$")
_CONFLICT_END_RE = re.compile(rf"^{re.escape(_RIGHT_MARKER)}(?: .*)?$")


def iter_cargo_manifests(repo_root: Path) -> list[Path]:
    """Return all Cargo.toml paths under repo_root, skipping build/vendor dirs."""
    manifests: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        if "Cargo.toml" in filenames:
            manifests.append(Path(dirpath) / "Cargo.toml")
    return manifests


def expand_workspace_members(
    workspace_dir: Path,
    members: list[str],
    excludes: list[str],
) -> tuple[list[Path], list[str]]:
    """Expand [workspace].members globs relative to workspace_dir."""
    resolved: list[Path] = []
    errors: list[str] = []
    seen: set[Path] = set()

    def is_excluded(rel_posix: str) -> bool:
        for pat in excludes:
            norm = pat.rstrip("/")
            if fnmatch.fnmatch(rel_posix, norm) or rel_posix.startswith(norm + "/"):
                return True
        return False

    for pattern in members:
        norm_pattern = pattern.rstrip("/")
        if any(ch in norm_pattern for ch in "*?["):
            matches = sorted(workspace_dir.glob(norm_pattern))
            dir_matches = [m for m in matches if m.is_dir()]
            if not dir_matches:
                errors.append(
                    f"{workspace_dir / 'Cargo.toml'}: workspace member glob "
                    f"{pattern!r} matched no directories"
                )
                continue
            for match in dir_matches:
                rel_posix = match.relative_to(workspace_dir).as_posix()
                if is_excluded(rel_posix):
                    continue
                manifest = match / "Cargo.toml"
                if manifest.is_file() and manifest not in seen:
                    seen.add(manifest)
                    resolved.append(manifest)
        else:
            member_dir = workspace_dir / norm_pattern
            rel_posix = Path(norm_pattern).as_posix()
            if is_excluded(rel_posix):
                continue
            manifest = member_dir / "Cargo.toml"
            if not manifest.is_file():
                errors.append(
                    f"{workspace_dir / 'Cargo.toml'}: workspace member "
                    f"{pattern!r} is missing {manifest.relative_to(workspace_dir)}"
                )
                continue
            if manifest not in seen:
                seen.add(manifest)
                resolved.append(manifest)

    return resolved, errors


def check_manifests(repo_root: Path) -> tuple[list[str], int, int]:
    """Validate TOML syntax/uniqueness and workspace member package uniqueness."""
    manifests = iter_cargo_manifests(repo_root)
    parsed: dict[Path, dict] = {}
    errors: list[str] = []

    for manifest in manifests:
        rel = manifest.relative_to(repo_root).as_posix()
        try:
            raw = manifest.read_text(encoding="utf-8")
        except OSError as exc:
            errors.append(f"{rel}: failed to read file: {exc}")
            continue
        try:
            data = tomllib.loads(raw)
        except tomllib.TOMLDecodeError as exc:
            errors.append(f"{rel}: TOML parse error (invalid syntax or duplicate key): {exc}")
            continue
        parsed[manifest] = data

        pkg_name = (
            data.get("package", {}).get("name") if isinstance(data.get("package"), dict) else None
        )
        if pkg_name != "arkhe-pqc-core":
            dep_tables: list[tuple[str, dict]] = []
            for section in ("dependencies", "dev-dependencies", "build-dependencies"):
                sec = data.get(section)
                if isinstance(sec, dict):
                    dep_tables.append((section, sec))
            ws_sec = data.get("workspace")
            if isinstance(ws_sec, dict) and isinstance(ws_sec.get("dependencies"), dict):
                dep_tables.append(("workspace.dependencies", ws_sec["dependencies"]))
            target_sec = data.get("target")
            if isinstance(target_sec, dict):
                for target_cfg, target_body in target_sec.items():
                    if not isinstance(target_body, dict):
                        continue
                    for section in ("dependencies", "dev-dependencies", "build-dependencies"):
                        sec = target_body.get(section)
                        if isinstance(sec, dict):
                            dep_tables.append((f"target.{target_cfg}.{section}", sec))
            for sec_name, sec_map in dep_tables:
                if "fips204" in sec_map:
                    errors.append(
                        f"{rel}: dependência direta proibida de 'fips204' em [{sec_name}]; "
                        "consuma exclusivamente via arkhe-pqc-core"
                    )

    workspace_count = 0
    for manifest, data in parsed.items():
        workspace = data.get("workspace")
        if not isinstance(workspace, dict):
            continue
        members = workspace.get("members")
        if not isinstance(members, list):
            continue
        workspace_count += 1
        excludes = workspace.get("exclude", [])
        if not isinstance(excludes, list):
            excludes = []

        workspace_dir = manifest.parent
        rel_ws = manifest.relative_to(repo_root).as_posix()
        member_manifests, expand_errors = expand_workspace_members(
            workspace_dir,
            [str(m) for m in members],
            [str(e) for e in excludes],
        )
        errors.extend(expand_errors)

        pkg_owners: dict[str, str] = {}
        # Include root package if this workspace manifest is also a package.
        root_pkg = data.get("package")
        if isinstance(root_pkg, dict) and isinstance(root_pkg.get("name"), str):
            pkg_owners[root_pkg["name"]] = rel_ws

        for member_manifest in member_manifests:
            rel_member = member_manifest.relative_to(repo_root).as_posix()
            member_data = parsed.get(member_manifest)
            if member_data is None:
                # Could happen if member was skipped or failed to parse above.
                try:
                    member_data = tomllib.loads(member_manifest.read_text(encoding="utf-8"))
                except (OSError, tomllib.TOMLDecodeError):
                    continue
            pkg = member_data.get("package")
            if not isinstance(pkg, dict) or not isinstance(pkg.get("name"), str):
                errors.append(f"{rel_ws}: workspace member {rel_member} has no [package].name")
                continue
            pkg_name = pkg["name"]
            if pkg_name in pkg_owners and pkg_owners[pkg_name] != rel_member:
                errors.append(
                    f"{rel_ws}: duplicate workspace package name {pkg_name!r} "
                    f"in {pkg_owners[pkg_name]} and {rel_member}"
                )
            else:
                pkg_owners[pkg_name] = rel_member

    return errors, len(manifests), workspace_count


def iter_tracked_files(repo_root: Path) -> list[Path]:
    """Return tracked files via git ls-files, falling back to os.walk."""
    if (repo_root / ".git").exists():
        proc = subprocess.run(
            ["git", "-C", str(repo_root), "ls-files", "-z"],
            capture_output=True,
            check=False,
        )
        if proc.returncode == 0:
            files: list[Path] = []
            for entry in proc.stdout.split(b"\x00"):
                if not entry:
                    continue
                rel_str = entry.decode("utf-8", errors="surrogateescape")
                parts = Path(rel_str).parts
                if any(part in SKIP_DIRS for part in parts):
                    continue
                path = repo_root / rel_str
                if path.is_file() and not path.is_symlink():
                    files.append(path)
            return files

    files = []
    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if path.is_file() and not path.is_symlink():
                files.append(path)
    return files


def check_conflict_markers(repo_root: Path) -> tuple[list[str], int]:
    """Scan text files for unresolved git merge conflict markers."""
    files = iter_tracked_files(repo_root)
    errors: list[str] = []
    scanned = 0

    for path in files:
        try:
            with path.open("rb") as fh:
                head = fh.read(8192)
                if b"\x00" in head:
                    continue
                rest = fh.read()
        except OSError:
            continue

        try:
            text = (head + rest).decode("utf-8")
        except UnicodeDecodeError:
            continue

        scanned += 1
        rel = path.relative_to(repo_root).as_posix()
        in_conflict = False
        for lineno, line in enumerate(text.splitlines(), start=1):
            if _CONFLICT_START_RE.match(line):
                in_conflict = True
                errors.append(
                    f"{rel}:{lineno}: unresolved git conflict start marker ({_LEFT_MARKER})"
                )
            elif in_conflict and _CONFLICT_BASE_RE.match(line):
                errors.append(
                    f"{rel}:{lineno}: unresolved git conflict base marker ({_BASE_MARKER})"
                )
            elif in_conflict and _CONFLICT_MID_RE.match(line):
                errors.append(f"{rel}:{lineno}: unresolved git conflict separator ({_MID_MARKER})")
            elif _CONFLICT_END_RE.match(line):
                in_conflict = False
                errors.append(
                    f"{rel}:{lineno}: unresolved git conflict end marker ({_RIGHT_MARKER})"
                )

    return errors, scanned


_PATHS_BLOCK_RE = re.compile(r"^(\s*)(paths|paths-ignore)\s*:\s*(?:#.*)?$")
_YAML_LIST_ITEM_RE = re.compile(r"^(\s*)-\s+(.+?)\s*$")
_JOBS_HEADER_RE = re.compile(r"^jobs\s*:\s*(?:#.*)?$")
_JOB_KEY_RE = re.compile(r"^(\s+)([A-Za-z0-9_-]+)\s*:\s*(?:#.*)?$")
_CHECKOUT_USES_RE = re.compile(r"^(\s*(?:-\s+)?)uses\s*:\s*actions/checkout@")
_WITH_KEY_VAL_RE = re.compile(r"^(\s*)(repository|path)\s*:\s*(.+?)\s*$")
_MANIFEST_PATH_RE = re.compile(
    r"--manifest-path(?:=|\s+)(?:\"([^\"]+)\"|'([^']+)'|([^\s'\"\\;#]+))"
)
_CHECK_MATCH_RE = re.compile(r"check_match\s+(['\"])(.*?)\1")
_GLOB_META_RE = re.compile(r"[*?\[\{]")
_REGEX_META_RE = re.compile(r"[*+?\[\]{}()\\]")


def _strip_yaml_scalar(raw: str) -> str:
    """Strip quotes and unquoted trailing comments from a single-line YAML scalar."""
    value = raw.strip()
    if not value:
        return ""
    if value[0] in ("'", '"'):
        quote = value[0]
        end = value.find(quote, 1)
        if end != -1:
            return value[1:end].strip()
        return value.strip(quote).strip()
    if " #" in value:
        value = value.split(" #", 1)[0].strip()
    return value


def _extract_regex_path_candidates(pattern: str) -> list[str]:
    """Extract literal repo-relative path tokens from a change-detection regex."""
    candidates: list[str] = []
    body = pattern.strip()
    if body.startswith("^(") and body.endswith(")"):
        body = body[2:-1]
    elif body.startswith("^"):
        body = body[1:]

    for branch in body.split("|"):
        token = branch.strip().lstrip("^").rstrip("$")
        if not token:
            continue
        unescaped = token.replace(r"\.", ".")
        if _REGEX_META_RE.search(unescaped):
            continue
        cleaned = unescaped.rstrip("/")
        if cleaned and ("/" in cleaned or "." in cleaned or cleaned == "os"):
            candidates.append(cleaned)
    return candidates


_USES_CHECKOUT_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*actions/checkout@")
_YAML_KV_RE = re.compile(r"^(\s*)([A-Za-z0-9_-]+)\s*:\s*(.+?)\s*$")


def _extract_external_checkout_paths(lines: list[str]) -> set[str]:
    """Extract normalized `path:` directories created by external `actions/checkout` steps."""
    external_paths: set[str] = set()
    idx = 0
    total = len(lines)
    while idx < total:
        line = lines[idx]
        if not _USES_CHECKOUT_RE.match(line):
            idx += 1
            continue
        stripped_uses = line.lstrip(" ")
        uses_indent = len(line) - len(stripped_uses)
        # If `- uses:` starts the step, sibling keys (`with:`) sit at `uses_indent + 2`;
        # if `uses:` sits under `- name:`, sibling keys (`with:`) sit at `uses_indent`.
        key_indent = uses_indent + 2 if stripped_uses.startswith("- ") else uses_indent
        has_external_repo = False
        checkout_path: str | None = None
        in_with = False
        with_indent = -1
        idx += 1
        while idx < total:
            cur = lines[idx]
            stripped = cur.strip()
            if not stripped or stripped.startswith("#"):
                idx += 1
                continue
            cur_indent = len(cur) - len(cur.lstrip(" "))
            if cur_indent < key_indent:
                break
            if stripped.startswith("- ") and cur_indent <= key_indent:
                break
            if in_with and cur_indent <= with_indent:
                in_with = False
            if not in_with:
                if cur_indent == key_indent and stripped == "with:":
                    in_with = True
                    with_indent = cur_indent
                idx += 1
                continue
            kv = _YAML_KV_RE.match(cur)
            if kv:
                key = kv.group(2)
                val = _strip_yaml_scalar(kv.group(3))
                if key == "repository" and val:
                    has_external_repo = True
                elif key == "path" and val and "$" not in val and "{{" not in val:
                    norm = val.strip().rstrip("/")
                    if norm and ".." not in Path(norm).parts:
                        checkout_path = norm
            idx += 1
        if has_external_repo and checkout_path:
            external_paths.add(checkout_path)
    return external_paths


def _is_under_external_checkout(manifest_arg: str, external_checkout_paths: set[str]) -> bool:
    """Return True if `manifest_arg` targets a file inside a dynamically checked-out external repo."""
    if not external_checkout_paths:
        return False
    candidate = Path(manifest_arg.strip())
    if candidate.is_absolute() or ".." in candidate.parts:
        return False
    norm = candidate.as_posix().lstrip("./").rstrip("/")
    for prefix in external_checkout_paths:
        clean_prefix = prefix.lstrip("./").rstrip("/")
        if norm == clean_prefix or norm.startswith(f"{clean_prefix}/"):
            return True
    return False


def audit_all_workflows(repo_root: Path) -> list[str]:
    """Audit all .github/workflows/*.yml files for stale paths and --manifest-path targets.

    Validates trigger path filters (`paths:` / `paths-ignore:`), change-detection
    regexes, and `--manifest-path` arguments against the repository tree using
    only the Python standard library.
    """
    workflows_dir = repo_root / ".github" / "workflows"
    if not workflows_dir.is_dir():
        return []

    workflow_files = sorted(
        p for p in workflows_dir.iterdir() if p.is_file() and p.suffix in {".yml", ".yaml"}
    )
    errors: list[str] = []

    for wf_path in workflow_files:
        rel = wf_path.relative_to(repo_root).as_posix()
        try:
            lines = wf_path.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            errors.append(f"{rel}: failed to read workflow file: {exc}")
            continue

        in_paths_block = False
        paths_indent = -1
        in_jobs = False
        job_indent: int | None = None
        external_checkout_paths: set[str] = set()
        checkout_uses_indent: int | None = None
        in_checkout_with = False
        checkout_with_indent = -1
        checkout_has_repo = False
        checkout_path = ""

        for lineno, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue

            indent = len(line) - len(line.lstrip(" "))

            if indent == 0:
                if _JOBS_HEADER_RE.match(line):
                    in_jobs = True
                    job_indent = None
                else:
                    in_jobs = False
                    job_indent = None
                external_checkout_paths = set()
                checkout_uses_indent = None
                in_checkout_with = False
                checkout_has_repo = False
                checkout_path = ""
            elif in_jobs:
                job_match = _JOB_KEY_RE.match(line)
                if job_match and (job_indent is None or indent == job_indent):
                    job_indent = indent
                    external_checkout_paths = set()
                    checkout_uses_indent = None
                    in_checkout_with = False
                    checkout_has_repo = False
                    checkout_path = ""

            if checkout_uses_indent is not None:
                if in_checkout_with and indent > checkout_with_indent:
                    kv_match = _WITH_KEY_VAL_RE.match(line)
                    if kv_match:
                        key, raw_val = kv_match.group(2), kv_match.group(3)
                        val = _strip_yaml_scalar(raw_val)
                        if key == "repository" and val:
                            checkout_has_repo = True
                        elif key == "path" and val:
                            path_obj = Path(val)
                            if not path_obj.is_absolute() and ".." not in path_obj.parts:
                                checkout_path = path_obj.as_posix().rstrip("/")
                        if checkout_has_repo and checkout_path:
                            external_checkout_paths.add(checkout_path)
                else:
                    in_checkout_with = False
                    if indent == checkout_uses_indent and stripped.startswith("with:"):
                        in_checkout_with = True
                        checkout_with_indent = indent
                    elif indent <= checkout_uses_indent:
                        checkout_uses_indent = None
                        checkout_has_repo = False
                        checkout_path = ""

            if in_jobs:
                checkout_match = _CHECKOUT_USES_RE.match(line)
                if checkout_match:
                    checkout_uses_indent = len(checkout_match.group(1))
                    in_checkout_with = False
                    checkout_with_indent = -1
                    checkout_has_repo = False
                    checkout_path = ""

            if in_paths_block:
                if indent <= paths_indent:
                    in_paths_block = False
                else:
                    item_match = _YAML_LIST_ITEM_RE.match(line)
                    if item_match:
                        raw_pat = _strip_yaml_scalar(item_match.group(2))
                        pat = raw_pat.lstrip("!")
                        if pat and "$" not in pat:
                            raw_prefix = _GLOB_META_RE.split(pat, maxsplit=1)[0]
                            has_glob = raw_prefix != pat
                            if has_glob and raw_prefix and not raw_prefix.endswith("/"):
                                if not any(repo_root.glob(pat)):
                                    errors.append(
                                        f"{rel}:{lineno}: workflow path filter {raw_pat!r} "
                                        f"matches no paths in repository"
                                    )
                            else:
                                prefix = raw_prefix.rstrip("/")
                                if prefix and not (repo_root / prefix).exists():
                                    errors.append(
                                        f"{rel}:{lineno}: workflow path filter {raw_pat!r} "
                                        f"references missing path {prefix!r}"
                                    )
                        continue
                    in_paths_block = False

            block_match = _PATHS_BLOCK_RE.match(line)
            if block_match:
                in_paths_block = True
                paths_indent = len(block_match.group(1))
                continue

            for m in _MANIFEST_PATH_RE.finditer(line):
                manifest_arg = next(g for g in m.groups() if g is not None)
                if "$" in manifest_arg:
                    continue
                if _is_under_external_checkout(manifest_arg, external_checkout_paths):
                    continue
                if not (repo_root / manifest_arg).is_file():
                    errors.append(
                        f"{rel}:{lineno}: --manifest-path references missing manifest "
                        f"{manifest_arg!r}"
                    )

            for m in _CHECK_MATCH_RE.finditer(line):
                regex_body = m.group(2)
                for candidate in _extract_regex_path_candidates(regex_body):
                    if not (repo_root / candidate).exists():
                        errors.append(
                            f"{rel}:{lineno}: workflow change-detection regex references "
                            f"missing path {candidate!r}"
                        )

    return errors


def check_workflow_manifest_paths(repo_root: Path) -> list[str]:
    """Backwards-compatible alias for `audit_all_workflows`."""
    return audit_all_workflows(repo_root)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Validate Cargo.toml manifests, workspace uniqueness, conflict markers, "
            "and GitHub Actions workflow path references."
        )
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Repository root directory to validate (default: parent of scripts/).",
    )
    args = parser.parse_args(argv)
    repo_root = args.repo_root.resolve()

    manifest_errors, manifest_count, workspace_count = check_manifests(repo_root)
    conflict_errors, scanned_files = check_conflict_markers(repo_root)
    workflow_errors = audit_all_workflows(repo_root)
    all_errors = manifest_errors + conflict_errors + workflow_errors

    if all_errors:
        for err in all_errors:
            print(f"ERROR: {err}", file=sys.stderr)
        print(
            f"FAILED: {len(all_errors)} issue(s) found across "
            f"{manifest_count} Cargo.toml manifest(s), {workspace_count} workspace(s), "
            f"{scanned_files} scanned file(s), and workflow audit.",
            file=sys.stderr,
        )
        return 1

    print(
        f"OK: validated {manifest_count} Cargo.toml manifest(s) across "
        f"{workspace_count} workspace(s), scanned {scanned_files} file(s) "
        "for conflict markers, and audited .github/workflows/."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
