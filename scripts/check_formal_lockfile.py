#!/usr/bin/env python3
"""Verify that formal Python proof dependencies are strictly hash-pinned.

Checks:
1. `formal/requirements-proofs.lock` exists, pins `z3-solver` and `numpy` with
   exact `==` versions, and attaches `--hash=sha256:<64-hex>` to every package.
2. `.github/workflows/formal.yml` installs exclusively from
   `formal/requirements-proofs.lock` with `--require-hashes` and contains no
   unpinned `pip install z3-solver` / `pip install numpy` commands.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

DEFAULT_ROOT = Path(__file__).resolve().parents[1]
LOCKFILE_REL = "formal/requirements-proofs.lock"
FORMAL_WORKFLOW_REL = ".github/workflows/formal.yml"
REQUIRED_PACKAGES = frozenset({"z3-solver", "numpy"})

CBOR_CORPUS_REL = "docs/contracts/vectors/arkhe-polyglot-cbor-corpus-v0.1"
CBOR_CORPUS_PACKAGE_ID = "ARKHE-POLYGLOT-CBOR-CONFORMANCE-CORPUS-v0.1"
CBOR_CORPUS_STATUS = "FIXTURE_PACKAGE_DRAFT"
CBOR_CORPUS_SSOT_REPO = "rafael-arkhe/arkhe-os"
CBOR_CORPUS_SSOT_REF = "rafael-arkhe/arkhe-os#654@075fb299bf93a41eaa43e971ebcebeb29b73f0a0"
CBOR_CORPUS_AOS_VECTORS_SHA256 = "187753cde13f297885bfa87de151adeb5d6142018fbe849489811f43030200d5"
CBOR_CORPUS_AOS_CDDL_SHA256 = "256f2b8b2afe6ff326b3b443f5cdafdbcd544a81273b2213b8dd09fd1b924a5a"
CBOR_CORPUS_REQUIRED_LOCKS = (
    "PARSERS_NOT_AUTHORIZED",
    "IMPLEMENTATION_NOT_AUTHORIZED",
    "TESTS_NOT_RUN",
    "HOMOLOGATION_NOT_ESTABLISHED",
    "FREEZE_NOT_AUTHORIZED",
)
CBOR_CORPUS_POSITIVE_IDS = frozenset(f"CBOR-V{i:03d}" for i in range(1, 16))
CBOR_CORPUS_NEGATIVE_IDS = frozenset(f"CBOR-N{i:03d}" for i in range(1, 20))

ADR_KOTLIN_EXCEPTION_REL = "docs/adr/ADR-033-admissao-excepcional-kotlin-mobile-android.md"
ALLOWED_KOTLIN_MOBILE_PATHS = frozenset(
    {
        "mobile/arkhe-field/android/app/src/main/java/space/safecore/arkhe/field/MainActivity.kt",
        "mobile/arkhe-field/android/app/src/main/java/space/safecore/arkhe/field/MainApplication.kt",
        "p2p/mobile/app/src/main/java/space/arkhe/mobile/attestation/StrongBoxAttestation.kt",
        "p2p/mobile/app/src/main/java/space/arkhe/mobile/mmr/LocalMmr.kt",
        "p2p/mobile/app/src/main/java/space/arkhe/mobile/wer/MobileWerManager.kt",
    }
)
ALLOWED_KOTLIN_GRADLE_SCRIPT_PATHS = frozenset(
    {
        "p2p/mobile/app/build.gradle.kts",
    }
)
EXCLUDED_LANGUAGE_EXTENSIONS: dict[str, str] = {
    ".jl": "Julia",
    ".r": "R",
    ".rmd": "R",
    ".java": "Java",
    ".kt": "Kotlin",
    ".kts": "Kotlin",
    ".hs": "Haskell",
    ".lhs": "Haskell",
    ".erl": "Erlang",
    ".hrl": "Erlang",
    ".ex": "Elixir",
    ".exs": "Elixir",
    ".ml": "OCaml",
    ".mli": "OCaml",
    ".scala": "Scala",
    ".sc": "Scala",
}
EXCLUDED_LANGUAGE_ADR_ALLOWLISTS: dict[str, tuple[str, frozenset[str]]] = {
    "Kotlin": (
        ADR_KOTLIN_EXCEPTION_REL,
        ALLOWED_KOTLIN_MOBILE_PATHS | ALLOWED_KOTLIN_GRADLE_SCRIPT_PATHS,
    ),
}
LANG_INVENTORY_SKIP_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "target",
        "vendor",
        "archive",
        "__pycache__",
        ".quadratic-agi",
    }
)
LANG_I06_SKIP_PREFIXES = (
    "cognition/arkhe-main/DeepInfer-main/",
    "packaging/skills/claims-ledger-workspace/",
)
GO_MOD_REQUIRE_RE = re.compile(r"^\s*require(?:\s+\(|\s+\S+\s+v\S+)")
PINNED_PKG_WITH_EXTRAS_RE = re.compile(
    r"\A([A-Za-z0-9_.-]+(?:\[[A-Za-z0-9_,.-]+\])?)==([A-Za-z0-9_.+-]+)\Z"
)

PINNED_PKG_RE = re.compile(r"\A([A-Za-z0-9_.-]+)==([A-Za-z0-9_.+-]+)\Z")
SHA256_HASH_RE = re.compile(r"\A--hash=sha256:([0-9a-f]{64})\Z")


def validate_lockfile(lockfile_path: Path) -> list[str]:
    errors: list[str] = []
    if not lockfile_path.is_file():
        return [f"Missing formal proof lockfile: {lockfile_path}"]

    raw_lines = lockfile_path.read_text(encoding="utf-8").splitlines()
    logical_entries: list[str] = []
    buf: list[str] = []
    for raw in raw_lines:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            if buf:
                logical_entries.append(" ".join(buf))
                buf = []
            continue
        if stripped.endswith("\\"):
            buf.append(stripped[:-1].strip())
        else:
            buf.append(stripped)
            logical_entries.append(" ".join(buf))
            buf = []
    if buf:
        logical_entries.append(" ".join(buf))

    if not logical_entries:
        return [f"Formal proof lockfile is empty: {lockfile_path}"]

    seen_packages: set[str] = set()
    for idx, entry in enumerate(logical_entries, start=1):
        tokens = entry.split()
        pkg_spec = tokens[0]
        match = PINNED_PKG_RE.fullmatch(pkg_spec)
        if not match:
            errors.append(
                f"{lockfile_path}: entry #{idx} is not strictly version-pinned (`pkg==ver`): {pkg_spec!r}"
            )
            continue
        pkg_name = match.group(1).lower()
        seen_packages.add(pkg_name)
        hash_tokens = tokens[1:]
        if not hash_tokens:
            errors.append(f"{lockfile_path}: package {pkg_spec!r} has no --hash=sha256:... entries")
            continue
        for tok in hash_tokens:
            if not SHA256_HASH_RE.fullmatch(tok):
                errors.append(
                    f"{lockfile_path}: package {pkg_spec!r} has invalid hash token {tok!r}"
                )

    missing = sorted(REQUIRED_PACKAGES - seen_packages)
    if missing:
        errors.append(
            f"{lockfile_path}: missing required formal proof package(s): {', '.join(missing)}"
        )

    return errors


def validate_formal_workflow(workflow_path: Path) -> list[str]:
    errors: list[str] = []
    if not workflow_path.is_file():
        return [f"Missing formal workflow: {workflow_path}"]

    text = workflow_path.read_text(encoding="utf-8")
    if "--require-hashes" not in text or LOCKFILE_REL not in text:
        errors.append(
            f"{workflow_path}: must install Python proof dependencies via `--require-hashes` from `{LOCKFILE_REL}`"
        )
    if re.search(r"pip\s+install[^\n]*(?:z3-solver|numpy)", text):
        errors.append(f"{workflow_path}: unpinned `pip install` of z3-solver/numpy is forbidden")
    if re.search(r"pip\s+install\s+--upgrade\s+pip", text):
        errors.append(f"{workflow_path}: unpinned `pip install --upgrade pip` is forbidden")
    return errors


def _is_skipped_lang_path(rel_posix: str) -> bool:
    parts = rel_posix.split("/")
    if any(part in LANG_INVENTORY_SKIP_DIRS for part in parts[:-1]):
        return True
    return any(rel_posix.startswith(prefix) for prefix in LANG_I06_SKIP_PREFIXES)


def _go_mod_has_requires(go_mod_path: Path) -> bool:
    in_require_block = False
    for raw in go_mod_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        if in_require_block:
            if line == ")":
                in_require_block = False
                continue
            return True
        if line == "require (" or line.startswith("require ("):
            in_require_block = True
            continue
        if GO_MOD_REQUIRE_RE.match(line):
            return True
    return False


def validate_python_requirements_hashes(req_path: Path, rel_path: str) -> list[str]:
    """Validate that every entry in a requirements*.txt file is pinned and SHA-256 hashed."""
    errors: list[str] = []
    raw_lines = req_path.read_text(encoding="utf-8", errors="replace").splitlines()
    logical_entries: list[tuple[int, str]] = []
    buf: list[str] = []
    entry_start = 1

    for lineno, raw in enumerate(raw_lines, start=1):
        code_only = raw.split("#", 1)[0].strip()
        if not code_only:
            if buf:
                logical_entries.append((entry_start, " ".join(buf)))
                buf = []
            continue
        if not buf:
            entry_start = lineno
        if code_only.endswith("\\"):
            buf.append(code_only[:-1].strip())
        else:
            buf.append(code_only)
            logical_entries.append((entry_start, " ".join(buf)))
            buf = []
    if buf:
        logical_entries.append((entry_start, " ".join(buf)))

    for lineno, entry in logical_entries:
        tokens = entry.split()
        if not tokens:
            continue
        if tokens[0].startswith("-"):
            errors.append(
                f"{rel_path}:{lineno}: unhashed pip directive `{tokens[0]}` violates LANG-I06"
            )
            continue
        first_hash_idx = next(
            (i for i, tok in enumerate(tokens) if tok.startswith("--hash=")),
            None,
        )
        if first_hash_idx is None:
            errors.append(
                f"{rel_path}:{lineno}: requirement `{tokens[0]}` missing `--hash=sha256:...` (LANG-I06)"
            )
            continue
        spec_part = " ".join(tokens[:first_hash_idx]).split(";", 1)[0].strip()
        if not PINNED_PKG_WITH_EXTRAS_RE.fullmatch(spec_part):
            errors.append(
                f"{rel_path}:{lineno}: requirement `{spec_part}` is not strictly version-pinned (`pkg==ver`)"
            )
            continue
        for tok in tokens[first_hash_idx:]:
            if not SHA256_HASH_RE.fullmatch(tok):
                errors.append(
                    f"{rel_path}:{lineno}: package `{spec_part}` has invalid hash token {tok!r}"
                )
    return errors


def validate_lang_inventory_and_lockfiles(root: Path) -> list[str]:
    """Validate LANG-001..015 (9 excluded languages + ADR-033 allowlist) and F6/LANG-I06 lockfiles."""
    errors: list[str] = []
    found_adr_languages: dict[tuple[str, str], list[str]] = {}

    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel_posix = path.relative_to(root).as_posix()
        if _is_skipped_lang_path(rel_posix):
            continue

        suffix_lower = path.suffix.lower()
        if suffix_lower in EXCLUDED_LANGUAGE_EXTENSIONS:
            lang_name = EXCLUDED_LANGUAGE_EXTENSIONS[suffix_lower]
            adr_entry = EXCLUDED_LANGUAGE_ADR_ALLOWLISTS.get(lang_name)
            if adr_entry is not None:
                adr_rel, allowed_paths = adr_entry
                found_adr_languages.setdefault((lang_name, adr_rel), []).append(rel_posix)
                if rel_posix not in allowed_paths:
                    errors.append(
                        f"LANG-001..015 violation: unregistered {lang_name} file `{rel_posix}` "
                        "(outside ADR-033 isolated mobile Android allowlist)"
                    )
            else:
                errors.append(
                    f"LANG-001..015 violation: excluded language {lang_name} file `{rel_posix}` "
                    f"({suffix_lower}) is forbidden without a formal ADR allowlist"
                )
        elif path.name == "go.mod":
            go_sum = path.with_name("go.sum")
            if not go_sum.is_file():
                errors.append(
                    f"LANG-I06 violation: Go module `{rel_posix}` is missing sibling `go.sum`"
                )
            elif (
                _go_mod_has_requires(path)
                and not go_sum.read_text(encoding="utf-8", errors="replace").strip()
            ):
                errors.append(
                    f"LANG-I06 violation: `{go_sum.relative_to(root).as_posix()}` is empty "
                    f"while `{rel_posix}` declares `require` directives"
                )
        elif path.name.startswith("requirements") and path.suffix == ".txt":
            errors.extend(validate_python_requirements_hashes(path, rel_posix))

    for (lang_name, adr_rel), matched_paths in sorted(found_adr_languages.items()):
        if not (root / adr_rel).is_file():
            errors.append(
                f"LANG-001..015 violation: {lang_name} files present ({len(matched_paths)}) but "
                f"`{adr_rel}` is missing"
            )

    if (root / "pyproject.toml").is_file() and not (root / "uv.lock").is_file():
        errors.append(
            "LANG-I06 violation: root `pyproject.toml` present without versioned `uv.lock`"
        )

    return errors


def _load_strict_json(path: Path) -> tuple[dict[str, object] | None, str | None]:
    if not path.is_file():
        return None, f"Missing CBOR corpus metadata file: {path}"

    def _no_dup_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
        obj: dict[str, object] = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError(f"duplicate JSON key {key!r}")
            obj[key] = value
        return obj

    def _reject_constant(token: str) -> object:
        raise ValueError(f"non-standard JSON constant {token!r}")

    try:
        parsed = json.loads(
            path.read_text(encoding="utf-8"),
            object_pairs_hook=_no_dup_pairs,
            parse_constant=_reject_constant,
        )
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        return None, f"FAIL_CLOSED: invalid JSON in `{path}`: {exc}"
    if not isinstance(parsed, dict):
        return None, f"FAIL_CLOSED: top-level JSON in `{path}` must be an object"
    return parsed, None


def validate_polyglot_cbor_corpus(root: Path) -> list[str]:
    """Validate reconciled CBOR corpus metadata JSONs, CBOR-N002/N018 amendments, and 34 .cbor SHA-256 digests."""
    errors: list[str] = []
    corpus_dir = root / CBOR_CORPUS_REL
    if not corpus_dir.is_dir():
        return [f"FAIL_CLOSED: missing CBOR corpus directory `{CBOR_CORPUS_REL}`"]

    docs: dict[str, dict[str, object]] = {}
    for fname in (
        "manifest.json",
        "error-registry.json",
        "traceability.json",
        "generation-report.json",
    ):
        doc, err = _load_strict_json(corpus_dir / fname)
        if err is not None:
            errors.append(err)
        elif doc is not None:
            docs[fname] = doc
    if errors:
        return errors

    manifest = docs["manifest.json"]
    error_registry = docs["error-registry.json"]
    traceability = docs["traceability.json"]
    generation_report = docs["generation-report.json"]

    for fname, doc in docs.items():
        if doc.get("package_id") != CBOR_CORPUS_PACKAGE_ID:
            errors.append(
                f"{CBOR_CORPUS_REL}/{fname}: package_id must be {CBOR_CORPUS_PACKAGE_ID!r}"
            )
        if doc.get("status") != CBOR_CORPUS_STATUS:
            errors.append(f"{CBOR_CORPUS_REL}/{fname}: status must be {CBOR_CORPUS_STATUS!r}")
        if doc.get("ssot_repository") != CBOR_CORPUS_SSOT_REPO:
            errors.append(
                f"{CBOR_CORPUS_REL}/{fname}: ssot_repository must be {CBOR_CORPUS_SSOT_REPO!r}"
            )
        if doc.get("ssot_reference") != CBOR_CORPUS_SSOT_REF:
            errors.append(
                f"{CBOR_CORPUS_REL}/{fname}: ssot_reference drift (expected {CBOR_CORPUS_SSOT_REF!r}, "
                f"got {doc.get('ssot_reference')!r})"
            )

    gov_locks = manifest.get("governance_locks")
    if not isinstance(gov_locks, dict):
        errors.append(f"{CBOR_CORPUS_REL}/manifest.json: missing governance_locks object")
    else:
        for lock in CBOR_CORPUS_REQUIRED_LOCKS:
            if gov_locks.get(lock) is not True:
                errors.append(
                    f"{CBOR_CORPUS_REL}/manifest.json: governance lock {lock} must be true"
                )

    gen_locks = generation_report.get("governance_locks")
    if (
        generation_report.get("execution_status") != "NOT_RUN"
        or generation_report.get("parsers_authorized") is not False
        or generation_report.get("implementation_authorized") is not False
        or generation_report.get("freeze_authorized") is not False
        or generation_report.get("homologation_status") != "NOT_ESTABLISHED"
        or generation_report.get("parser_runs") != []
        or generation_report.get("interop_results") != []
        or not isinstance(gen_locks, list)
        or set(gen_locks) != set(CBOR_CORPUS_REQUIRED_LOCKS)
    ):
        errors.append(
            f"{CBOR_CORPUS_REL}/generation-report.json: must preserve honest NOT_RUN / NOT_ESTABLISHED governance state"
        )

    rec = manifest.get("reconciliation")
    if (
        not isinstance(rec, dict)
        or rec.get("canonical_aos_cbor_profile") != "AOS-CBOR-C14N-1"
        or rec.get("aos_cp_vectors_sha256") != CBOR_CORPUS_AOS_VECTORS_SHA256
        or rec.get("aos_core_cddl_sha256") != CBOR_CORPUS_AOS_CDDL_SHA256
        or rec.get("competing_standard_created") is not False
        or rec.get("existing_vectors_modified") is not False
    ):
        errors.append(f"{CBOR_CORPUS_REL}/manifest.json: reconciliation metadata drifted from SSOT")

    tr_rec = traceability.get("aos_cbor_c14n_1_reconciliation")
    if (
        not isinstance(tr_rec, dict)
        or tr_rec.get("aos_cp_vectors_sha256") != CBOR_CORPUS_AOS_VECTORS_SHA256
        or tr_rec.get("aos_core_cddl_sha256") != CBOR_CORPUS_AOS_CDDL_SHA256
    ):
        errors.append(
            f"{CBOR_CORPUS_REL}/traceability.json: aos_cbor_c14n_1_reconciliation drifted from SSOT"
        )

    amendments = manifest.get("normative_amendments")
    if not isinstance(amendments, dict):
        errors.append(f"{CBOR_CORPUS_REL}/manifest.json: missing normative_amendments object")
    else:
        n002 = amendments.get("CBOR-N002")
        if (
            not isinstance(n002, dict)
            or n002.get("fixture_id") != "CBOR-N002"
            or n002.get("subprofile") != "AOS-CBOR-C14N-1"
            or n002.get("map_key_policy") != "int_only"
            or n002.get("superset_profile") != "ARKHE-CBOR-C14N-1"
            or n002.get("superset_map_key_policy") != "int_or_tstr"
            or n002.get("expected_error_code") != "ERR_CBOR_NON_INTEGER_MAP_KEY"
            or n002.get("error_layer") != "cbor_parser_syntax"
        ):
            errors.append(
                f"{CBOR_CORPUS_REL}/manifest.json: normative_amendments.CBOR-N002 must bind AOS-CBOR-C14N-1 (int_only)"
            )
        n018 = amendments.get("CBOR-N018")
        if (
            not isinstance(n018, dict)
            or n018.get("fixture_id") != "CBOR-N018"
            or n018.get("expected_error_code") != "ERR_SCHEMA_INT_OUT_OF_RANGE"
            or n018.get("error_layer") != "schema_profile_validation"
            or n018.get("forbidden_error_layer") != "cbor_parser_syntax"
        ):
            errors.append(
                f"{CBOR_CORPUS_REL}/manifest.json: normative_amendments.CBOR-N018 must bind schema_profile_validation"
            )

    counts = manifest.get("counts")
    if counts != {"positive": 15, "negative": 19, "total": 34}:
        errors.append(
            f"{CBOR_CORPUS_REL}/manifest.json: counts must be positive=15, negative=19, total=34"
        )

    fixtures = manifest.get("fixtures")
    if not isinstance(fixtures, list) or len(fixtures) != 34:
        errors.append(f"{CBOR_CORPUS_REL}/manifest.json: expected exactly 34 fixtures")
        return errors

    pos_ids: set[str] = set()
    neg_ids: set[str] = set()
    manifest_paths: set[str] = set()
    manifest_by_id: dict[str, dict[str, object]] = {}

    for fx in fixtures:
        if not isinstance(fx, dict):
            errors.append(f"{CBOR_CORPUS_REL}/manifest.json: fixture entry must be an object")
            continue
        fx_id = fx.get("id")
        rel_path = fx.get("path")
        if not isinstance(fx_id, str) or not isinstance(rel_path, str):
            errors.append(f"{CBOR_CORPUS_REL}/manifest.json: fixture missing string id/path")
            continue
        if fx_id in manifest_by_id:
            errors.append(f"{CBOR_CORPUS_REL}/manifest.json: duplicate fixture id {fx_id!r}")
            continue
        manifest_by_id[fx_id] = fx
        manifest_paths.add(rel_path)

        cls = fx.get("classification")
        if cls == "positive":
            pos_ids.add(fx_id)
            if (
                fx.get("expected_result") != "ACCEPT"
                or fx.get("expected_error_code") is not None
                or fx.get("error_layer") is not None
            ):
                errors.append(
                    f"{CBOR_CORPUS_REL}/manifest.json: invalid positive fixture metadata for {fx_id}"
                )
        elif cls == "negative":
            neg_ids.add(fx_id)
            if (
                fx.get("expected_result") != "REJECT"
                or not isinstance(fx.get("expected_error_code"), str)
                or fx.get("error_layer") not in {"cbor_parser_syntax", "schema_profile_validation"}
            ):
                errors.append(
                    f"{CBOR_CORPUS_REL}/manifest.json: invalid negative fixture metadata for {fx_id}"
                )
        else:
            errors.append(
                f"{CBOR_CORPUS_REL}/manifest.json: invalid classification {cls!r} for {fx_id}"
            )

        cbor_path = corpus_dir / rel_path
        if not cbor_path.is_file():
            errors.append(f"{CBOR_CORPUS_REL}/{rel_path}: missing binary fixture file for {fx_id}")
            continue
        raw = cbor_path.read_bytes()
        if len(raw) != fx.get("byte_length"):
            errors.append(
                f"{CBOR_CORPUS_REL}/{rel_path}: byte_length mismatch for {fx_id} "
                f"(disk={len(raw)}, manifest={fx.get('byte_length')!r})"
            )
        if raw.hex() != fx.get("hex"):
            errors.append(f"{CBOR_CORPUS_REL}/{rel_path}: hex content mismatch for {fx_id}")
        actual_sha = hashlib.sha256(raw).hexdigest()
        if actual_sha != fx.get("sha256"):
            errors.append(
                f"{CBOR_CORPUS_REL}/{rel_path}: SHA-256 mismatch for {fx_id} "
                f"(disk={actual_sha}, manifest={fx.get('sha256')!r})"
            )

    if pos_ids != CBOR_CORPUS_POSITIVE_IDS:
        errors.append(
            f"{CBOR_CORPUS_REL}/manifest.json: positive fixture IDs must be CBOR-V001..CBOR-V015"
        )
    if neg_ids != CBOR_CORPUS_NEGATIVE_IDS:
        errors.append(
            f"{CBOR_CORPUS_REL}/manifest.json: negative fixture IDs must be CBOR-N001..CBOR-N019"
        )

    n002_fx = manifest_by_id.get("CBOR-N002")
    if (
        not isinstance(n002_fx, dict)
        or n002_fx.get("subprofile") != "AOS-CBOR-C14N-1"
        or n002_fx.get("map_key_policy") != "int_only"
        or n002_fx.get("expected_error_code") != "ERR_CBOR_NON_INTEGER_MAP_KEY"
        or n002_fx.get("error_layer") != "cbor_parser_syntax"
    ):
        errors.append(
            f"{CBOR_CORPUS_REL}/manifest.json: fixture CBOR-N002 must declare subprofile=AOS-CBOR-C14N-1 and map_key_policy=int_only"
        )
    n018_fx = manifest_by_id.get("CBOR-N018")
    if (
        not isinstance(n018_fx, dict)
        or n018_fx.get("expected_error_code") != "ERR_SCHEMA_INT_OUT_OF_RANGE"
        or n018_fx.get("error_layer") != "schema_profile_validation"
    ):
        errors.append(
            f"{CBOR_CORPUS_REL}/manifest.json: fixture CBOR-N018 must declare error_layer=schema_profile_validation"
        )

    disk_paths: set[str] = set()
    for subdir in ("fixtures/positive", "fixtures/negative"):
        sub_path = corpus_dir / subdir
        if not sub_path.is_dir():
            errors.append(f"{CBOR_CORPUS_REL}/{subdir}: missing fixture directory")
            continue
        for entry in sorted(sub_path.iterdir()):
            if entry.is_file():
                disk_paths.add(f"{subdir}/{entry.name}")
    if disk_paths != manifest_paths:
        errors.append(
            f"{CBOR_CORPUS_REL}: disk .cbor fixtures diverge from manifest.json "
            f"(missing={sorted(manifest_paths - disk_paths)}, extra={sorted(disk_paths - manifest_paths)})"
        )

    # Cross-check error-registry.json
    layers = error_registry.get("layers")
    if not isinstance(layers, dict):
        errors.append(f"{CBOR_CORPUS_REL}/error-registry.json: missing layers object")
    else:
        syntax_ids = set((layers.get("cbor_parser_syntax") or {}).get("fixture_ids") or [])
        schema_ids = set((layers.get("schema_profile_validation") or {}).get("fixture_ids") or [])
        if "CBOR-N018" in syntax_ids or "CBOR-N018" not in schema_ids:
            errors.append(
                f"{CBOR_CORPUS_REL}/error-registry.json: CBOR-N018 must be in schema_profile_validation and excluded from cbor_parser_syntax"
            )
        if (
            not syntax_ids.isdisjoint(schema_ids)
            or (syntax_ids | schema_ids) != CBOR_CORPUS_NEGATIVE_IDS
        ):
            errors.append(
                f"{CBOR_CORPUS_REL}/error-registry.json: layers must partition CBOR-N001..CBOR-N019"
            )

    norm_rules = error_registry.get("normative_rules")
    if not isinstance(norm_rules, list):
        errors.append(f"{CBOR_CORPUS_REL}/error-registry.json: missing normative_rules list")
    else:
        rules_by_id = {
            r.get("rule_id"): r
            for r in norm_rules
            if isinstance(r, dict) and isinstance(r.get("rule_id"), str)
        }
        r_n002 = rules_by_id.get("CBOR-N002-AOS-SUBPROFILE-BOUNDARY")
        if (
            not isinstance(r_n002, dict)
            or r_n002.get("fixture_id") != "CBOR-N002"
            or r_n002.get("required_subprofile") != "AOS-CBOR-C14N-1"
            or r_n002.get("map_key_policy") != "int_only"
            or r_n002.get("required_error_code") != "ERR_CBOR_NON_INTEGER_MAP_KEY"
            or r_n002.get("required_error_layer") != "cbor_parser_syntax"
        ):
            errors.append(
                f"{CBOR_CORPUS_REL}/error-registry.json: missing or invalid CBOR-N002-AOS-SUBPROFILE-BOUNDARY rule"
            )
        r_n018 = rules_by_id.get("CBOR-N018-SCHEMA-LAYER-BOUNDARY")
        if (
            not isinstance(r_n018, dict)
            or r_n018.get("fixture_id") != "CBOR-N018"
            or r_n018.get("required_error_code") != "ERR_SCHEMA_INT_OUT_OF_RANGE"
            or r_n018.get("required_error_layer") != "schema_profile_validation"
            or r_n018.get("forbidden_error_layer") != "cbor_parser_syntax"
        ):
            errors.append(
                f"{CBOR_CORPUS_REL}/error-registry.json: missing or invalid CBOR-N018-SCHEMA-LAYER-BOUNDARY rule"
            )

    err_codes = error_registry.get("error_codes")
    if not isinstance(err_codes, list):
        errors.append(f"{CBOR_CORPUS_REL}/error-registry.json: missing error_codes list")
    else:
        code_entries = {
            e.get("code"): e
            for e in err_codes
            if isinstance(e, dict) and isinstance(e.get("code"), str)
        }
        non_int_entry = code_entries.get("ERR_CBOR_NON_INTEGER_MAP_KEY")
        if (
            not isinstance(non_int_entry, dict)
            or non_int_entry.get("subprofile") != "AOS-CBOR-C14N-1"
            or non_int_entry.get("normative_rule") != "CBOR-N002-AOS-SUBPROFILE-BOUNDARY"
            or non_int_entry.get("error_layer") != "cbor_parser_syntax"
        ):
            errors.append(
                f"{CBOR_CORPUS_REL}/error-registry.json: ERR_CBOR_NON_INTEGER_MAP_KEY must bind AOS-CBOR-C14N-1"
            )
        for fx_id in sorted(CBOR_CORPUS_NEGATIVE_IDS):
            fx = manifest_by_id.get(fx_id)
            if not isinstance(fx, dict):
                continue
            code = fx.get("expected_error_code")
            layer = fx.get("error_layer")
            code_entry = code_entries.get(code) if isinstance(code, str) else None
            if not isinstance(code_entry, dict) or code_entry.get("error_layer") != layer:
                errors.append(
                    f"{CBOR_CORPUS_REL}/error-registry.json: error_layer mismatch for {fx_id} ({code!r})"
                )

    # Cross-check traceability.json
    trace_rows = traceability.get("fixture_traceability")
    if not isinstance(trace_rows, list) or len(trace_rows) != 34:
        errors.append(
            f"{CBOR_CORPUS_REL}/traceability.json: expected exactly 34 fixture_traceability entries"
        )
    else:
        traced_by_id: dict[str, dict[str, object]] = {}
        for row in trace_rows:
            if not isinstance(row, dict) or not isinstance(row.get("fixture_id"), str):
                errors.append(
                    f"{CBOR_CORPUS_REL}/traceability.json: malformed fixture_traceability row"
                )
                continue
            traced_by_id[row["fixture_id"]] = row
        if set(traced_by_id.keys()) != (CBOR_CORPUS_POSITIVE_IDS | CBOR_CORPUS_NEGATIVE_IDS):
            errors.append(
                f"{CBOR_CORPUS_REL}/traceability.json: fixture_id set diverges from manifest.json"
            )
        for fx_id, fx in manifest_by_id.items():
            row = traced_by_id.get(fx_id)
            if not isinstance(row, dict):
                continue
            for field in (
                "classification",
                "expected_result",
                "expected_error_code",
                "error_layer",
            ):
                if row.get(field) != fx.get(field):
                    errors.append(
                        f"{CBOR_CORPUS_REL}/traceability.json: {fx_id}.{field} diverges from manifest.json"
                    )
        tr_n002 = traced_by_id.get("CBOR-N002")
        if (
            not isinstance(tr_n002, dict)
            or tr_n002.get("subprofile") != "AOS-CBOR-C14N-1"
            or tr_n002.get("map_key_policy") != "int_only"
        ):
            errors.append(
                f"{CBOR_CORPUS_REL}/traceability.json: CBOR-N002 must declare subprofile=AOS-CBOR-C14N-1 and map_key_policy=int_only"
            )
        tr_n018 = traced_by_id.get("CBOR-N018")
        if (
            not isinstance(tr_n018, dict)
            or tr_n018.get("error_layer") != "schema_profile_validation"
            or tr_n018.get("forbidden_layer_classification") != "cbor_parser_syntax"
        ):
            errors.append(
                f"{CBOR_CORPUS_REL}/traceability.json: CBOR-N018 must declare schema_profile_validation and forbid cbor_parser_syntax"
            )

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify hash-pinned formal proof lockfile, LANG-001..015 inventory, and LANG-I06 lockfiles."
    )
    parser.add_argument(
        "--root", type=Path, default=DEFAULT_ROOT, help="Repository root directory."
    )
    args = parser.parse_args(argv)
    root = args.root.resolve()

    errors: list[str] = []
    errors.extend(validate_lockfile(root / LOCKFILE_REL))
    errors.extend(validate_formal_workflow(root / FORMAL_WORKFLOW_REL))
    errors.extend(validate_lang_inventory_and_lockfiles(root))
    errors.extend(validate_polyglot_cbor_corpus(root))

    if errors:
        print(
            f"FAIL: Lockfile, LANG-001..015/LANG-I06 & CBOR corpus verification failed ({len(errors)} error(s)):",
            file=sys.stderr,
        )
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        f"PASS: Formal proof lockfile ({LOCKFILE_REL}), {FORMAL_WORKFLOW_REL}, "
        "LANG-001..015 inventory, LANG-I06 lockfiles, and CBOR corpus v0.1 are compliant."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
