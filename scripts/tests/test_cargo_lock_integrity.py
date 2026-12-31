import ast
import os
import re
import sys
import tempfile
import tomllib
import unittest
from collections import Counter
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "scripts"))

import check_cargo_manifests  # noqa: E402

CARGO_LOCK = REPO_ROOT / "Cargo.lock"
CARGO_TOML = REPO_ROOT / "Cargo.toml"
COGNITION_CONFORMANCE = REPO_ROOT / "scripts" / "cognition_conformance.py"

MIN_HICKORY_VERSION = (0, 26, 2)
MIN_LRU_VERSION = (0, 18, 2)
MIN_CRYPTO_BIGINT_VERSION = (0, 7, 6)
_SEMVER_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:-([^+]+))?(?:\+.+)?$")


def _is_version_below(version: str, minimum: tuple[int, int, int]) -> bool:
    match = _SEMVER_RE.match(version)
    if not match:
        return True
    core = (int(match.group(1)), int(match.group(2)), int(match.group(3)))
    prerelease = match.group(4)
    if core != minimum:
        return core < minimum
    return prerelease is not None


def find_forbidden_lockfile_packages(lockfile_data: dict) -> list[str]:
    """Return human-readable errors for forbidden libp2p umbrella, vulnerable hickory/lru/crypto-bigint, or LGPL malachite entries."""
    errors: list[str] = []
    for pkg in lockfile_data.get("package", []):
        name = pkg.get("name", "")
        version = pkg.get("version", "")
        if name == "libp2p":
            errors.append(
                f"forbidden umbrella crate {name} {version} "
                "(use direct libp2p-* sub-crates instead)"
            )
        elif name in ("hickory-proto", "hickory-resolver") and _is_version_below(
            version, MIN_HICKORY_VERSION
        ):
            min_str = ".".join(str(part) for part in MIN_HICKORY_VERSION)
            errors.append(
                f"vulnerable {name} {version} (< {min_str}) is forbidden in root Cargo.lock"
            )
        elif name == "lru" and _is_version_below(version, MIN_LRU_VERSION):
            min_str = ".".join(str(part) for part in MIN_LRU_VERSION)
            errors.append(
                f"vulnerable {name} {version} (< {min_str}) is forbidden in root Cargo.lock "
                "(RUSTSEC-2026-0002 / RUSTSEC-2026-0253)"
            )
        elif name == "crypto-bigint" and _is_version_below(version, MIN_CRYPTO_BIGINT_VERSION):
            min_str = ".".join(str(part) for part in MIN_CRYPTO_BIGINT_VERSION)
            errors.append(
                f"vulnerable {name} {version} (< {min_str}) is forbidden in root Cargo.lock "
                "(RUSTSEC-2026-0387)"
            )
        elif name == "malachite" or name.startswith("malachite-"):
            errors.append(
                f"forbidden LGPL-3.0-only crate {name} {version} "
                "(isolate RISC Zero prover crates out of root Cargo.lock)"
            )
    return errors


ZERO_TOLERANCE_GIT_PREFIXES = ("https://github.com/rafael-arkhe/",)


def iter_active_cargo_locks(repo_root: Path) -> list[Path]:
    """Return all active Cargo.lock paths under repo_root.

    Excludes build/vendor directories (check_cargo_manifests.SKIP_DIRS) and
    historical evidence snapshots under docs/evidence/.
    """
    lockfiles: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(repo_root):
        rel_dir = Path(dirpath).relative_to(repo_root)
        filtered_dirs: list[str] = []
        for dirname in sorted(dirnames):
            if dirname in check_cargo_manifests.SKIP_DIRS:
                continue
            if rel_dir == Path("docs") and dirname == "evidence":
                continue
            filtered_dirs.append(dirname)
        dirnames[:] = filtered_dirs
        if "Cargo.lock" in filenames:
            lockfiles.append(Path(dirpath) / "Cargo.lock")
    return sorted(lockfiles)


def _canonicalize_git_url(raw_url: str) -> tuple[str, bool]:
    """Return (canonical_repo_url, had_dot_git_suffix) for a git URL."""
    parsed = urlsplit(raw_url)
    clean_path = parsed.path.rstrip("/")
    had_dot_git = clean_path.endswith(".git")
    canonical_path = clean_path[:-4] if had_dot_git else clean_path
    canonical_repo = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}{canonical_path}"
    return canonical_repo, had_dot_git


def _is_zero_tolerance_git_repo(canonical_repo: str) -> bool:
    """Return True for repositories that never permit multi-SHA multi-tag exemptions."""
    lowered = canonical_repo.lower()
    return any(lowered.startswith(prefix) for prefix in ZERO_TOLERANCE_GIT_PREFIXES)


def extract_manifest_git_policy(
    manifest_data: dict,
) -> tuple[set[tuple[str, str]], list[tuple[str, str, str, str, bool]]]:
    """Extract authorized [patch.crates-io] multi-tag pairs and pinned git `rev` deps.

    Returns:
      - authorized_patch_tags: set of `(canonical_repo, tag)` explicitly declared
        under `[patch.crates-io]` for non-zero-tolerance repositories.
      - pinned_revs: list of `(section, pkg_name, canonical_repo, rev, required_in_lockfile)`
        for every dependency table entry declaring both `git` and `rev`.
    """
    authorized_patch_tags: set[tuple[str, str]] = set()
    pinned_revs: list[tuple[str, str, str, str, bool]] = []

    dep_tables: list[tuple[str, dict, bool]] = []
    for section in ("dependencies", "dev-dependencies", "build-dependencies"):
        sec = manifest_data.get(section)
        if isinstance(sec, dict):
            dep_tables.append((section, sec, True))

    ws_sec = manifest_data.get("workspace")
    if isinstance(ws_sec, dict) and isinstance(ws_sec.get("dependencies"), dict):
        dep_tables.append(("workspace.dependencies", ws_sec["dependencies"], False))

    target_sec = manifest_data.get("target")
    if isinstance(target_sec, dict):
        for target_cfg, target_body in target_sec.items():
            if not isinstance(target_body, dict):
                continue
            for section in ("dependencies", "dev-dependencies", "build-dependencies"):
                sec = target_body.get(section)
                if isinstance(sec, dict):
                    dep_tables.append((f"target.{target_cfg}.{section}", sec, True))

    patch_sec = manifest_data.get("patch")
    if isinstance(patch_sec, dict):
        for registry_name, registry_patches in patch_sec.items():
            if not isinstance(registry_patches, dict):
                continue
            dep_tables.append((f"patch.{registry_name}", registry_patches, False))
            if registry_name == "crates-io":
                for spec in registry_patches.values():
                    if not isinstance(spec, dict):
                        continue
                    git_url = spec.get("git")
                    tag = spec.get("tag")
                    if isinstance(git_url, str) and isinstance(tag, str) and tag.strip():
                        canonical_repo, _ = _canonicalize_git_url(git_url)
                        if not _is_zero_tolerance_git_repo(canonical_repo):
                            authorized_patch_tags.add((canonical_repo, tag.strip()))

    for section, table, required in dep_tables:
        for dep_key, spec in table.items():
            if not isinstance(spec, dict):
                continue
            git_url = spec.get("git")
            rev = spec.get("rev")
            if isinstance(git_url, str) and isinstance(rev, str) and rev.strip():
                canonical_repo, _ = _canonicalize_git_url(git_url)
                pkg_name = str(spec.get("package") or dep_key)
                pinned_revs.append((section, pkg_name, canonical_repo, rev.strip(), required))

    return authorized_patch_tags, pinned_revs


def check_lockfile_git_repo_sha_uniqueness(
    lockfile_data: dict,
    *,
    authorized_patch_tags: set[tuple[str, str]] | None = None,
) -> list[str]:
    """Return fail-closed errors if any git source repo uses >1 SHA or a `.git` URL suffix.

    Repositories matching ZERO_TOLERANCE_GIT_PREFIXES (e.g. `rafael-arkhe/*`)
    always enforce `<= 1 SHA/repo`. Other repositories may hold multiple SHAs
    only when every SHA in the lockfile is backed exclusively by distinct
    `(canonical_repo, tag)` pairs explicitly authorized via `[patch.crates-io]`.
    """
    errors: list[str] = []
    repo_shas: dict[str, dict[str, set[str]]] = {}
    repo_sha_tags: dict[str, dict[str, set[str | None]]] = {}
    reported_dot_git: set[tuple[str, str]] = set()
    allowed_tags = authorized_patch_tags or set()

    for pkg in lockfile_data.get("package", []):
        source = pkg.get("source")
        if not isinstance(source, str) or not source.startswith("git+"):
            continue

        pkg_name = str(pkg.get("name", "<unknown>"))
        raw_url = source[4:]
        parsed = urlsplit(raw_url)
        canonical_repo, had_dot_git = _canonicalize_git_url(raw_url)

        if had_dot_git:
            key = (pkg_name, source)
            if key not in reported_dot_git:
                reported_dot_git.add(key)
                errors.append(
                    f"non-canonical `.git` suffix in git source for {pkg_name} ({source}); "
                    "remove `.git`"
                )

        query = parse_qs(parsed.query)
        sha = parsed.fragment.strip()
        if not sha:
            rev_values = query.get("rev", [])
            sha = rev_values[0].strip() if rev_values else ""
        if not sha:
            errors.append(f"unpinned git source without commit SHA for {pkg_name} ({source})")
            continue

        tag_values = [value.strip() for value in query.get("tag", []) if value.strip()]
        tag = tag_values[0] if len(tag_values) == 1 else None

        repo_shas.setdefault(canonical_repo, {}).setdefault(sha, set()).add(pkg_name)
        repo_sha_tags.setdefault(canonical_repo, {}).setdefault(sha, set()).add(tag)

    for canonical_repo, sha_map in sorted(repo_shas.items()):
        if len(sha_map) <= 1:
            continue

        if not _is_zero_tolerance_git_repo(canonical_repo) and allowed_tags:
            tag_to_shas: dict[str, set[str]] = {}
            all_authorized = True
            for sha, tags in repo_sha_tags[canonical_repo].items():
                if not tags or any(
                    tag is None or (canonical_repo, tag) not in allowed_tags for tag in tags
                ):
                    all_authorized = False
                    break
                for tag in tags:
                    assert tag is not None
                    tag_to_shas.setdefault(tag, set()).add(sha)
            if all_authorized and all(len(shas) == 1 for shas in tag_to_shas.values()):
                continue

        details = ", ".join(
            f"{sha} ({', '.join(sorted(pkgs))})" for sha, pkgs in sorted(sha_map.items())
        )
        errors.append(
            f"git repository {canonical_repo} is pinned to multiple SHAs "
            f"({len(sha_map)} > 1): {details}"
        )

    return errors


def check_manifest_lockfile_git_rev_parity(
    manifest_data: dict,
    lockfile_data: dict,
) -> list[str]:
    """Validate that every git `rev` declared in Cargo.toml matches Cargo.lock."""
    _, pinned_revs = extract_manifest_git_policy(manifest_data)
    if not pinned_revs:
        return []

    pkg_repo_shas: dict[tuple[str, str], set[str]] = {}
    repo_shas: dict[str, set[str]] = {}

    for pkg in lockfile_data.get("package", []):
        source = pkg.get("source")
        if not isinstance(source, str) or not source.startswith("git+"):
            continue
        pkg_name = str(pkg.get("name", "<unknown>"))
        raw_url = source[4:]
        parsed = urlsplit(raw_url)
        canonical_repo, _ = _canonicalize_git_url(raw_url)
        sha = parsed.fragment.strip()
        if not sha:
            rev_values = parse_qs(parsed.query).get("rev", [])
            sha = rev_values[0].strip() if rev_values else ""
        if not sha:
            continue
        pkg_repo_shas.setdefault((canonical_repo, pkg_name), set()).add(sha)
        repo_shas.setdefault(canonical_repo, set()).add(sha)

    errors: list[str] = []
    seen_errors: set[str] = set()
    for section, pkg_name, canonical_repo, manifest_rev, required in pinned_revs:
        lock_shas = pkg_repo_shas.get((canonical_repo, pkg_name), set())
        if lock_shas:
            for lock_sha in sorted(lock_shas):
                if lock_sha != manifest_rev:
                    msg = (
                        f"manifest [{section}] {pkg_name} rev {manifest_rev} != "
                        f"lockfile rev {lock_sha} ({canonical_repo})"
                    )
                    if msg not in seen_errors:
                        seen_errors.add(msg)
                        errors.append(msg)
        elif required:
            msg = (
                f"manifest [{section}] {pkg_name} rev {manifest_rev} ({canonical_repo}) "
                "is missing from Cargo.lock"
            )
            if msg not in seen_errors:
                seen_errors.add(msg)
                errors.append(msg)
        elif canonical_repo in repo_shas and manifest_rev not in repo_shas[canonical_repo]:
            lock_revs = ", ".join(sorted(repo_shas[canonical_repo]))
            msg = (
                f"manifest [{section}] {pkg_name} rev {manifest_rev} != "
                f"lockfile rev {lock_revs} ({canonical_repo})"
            )
            if msg not in seen_errors:
                seen_errors.add(msg)
                errors.append(msg)

    return errors


def find_ambiguous_lockfile_dependencies(lockfile_data: dict) -> list[str]:
    """Return human-readable errors for any ambiguous dependency entries in Cargo.lock.

    Cargo requires dependency strings in `[[package]].dependencies` to include a
    version qualifier (`"<name> <version>"`) whenever `<name>` appears in more
    than one `[[package]]` table (whether due to multiple versions or multiple
    sources), and a source qualifier (`"<name> <version> (<source>)"`) whenever
    multiple `[[package]]` tables share both the same `name` and `version`.
    """
    packages = lockfile_data.get("package", [])
    name_counts = Counter(pkg["name"] for pkg in packages)
    name_version_counts = Counter((pkg["name"], pkg["version"]) for pkg in packages)
    name_version_local_counts = Counter(
        (pkg["name"], pkg["version"]) for pkg in packages if "source" not in pkg
    )

    errors: list[str] = []
    for pkg in packages:
        pkg_label = f"{pkg['name']} {pkg['version']}"
        for dep in pkg.get("dependencies", []):
            parts = dep.split()
            if not parts:
                errors.append(f"{pkg_label}: empty dependency entry")
                continue

            dep_name = parts[0]
            if name_counts[dep_name] > 1:
                if len(parts) < 2:
                    errors.append(
                        f"{pkg_label}: unqualified dependency {dep!r} "
                        f"(appears {name_counts[dep_name]} times in Cargo.lock)"
                    )
                    continue

                dep_version = parts[1]
                key = (dep_name, dep_version)
                if (
                    name_version_counts[key] > 1
                    and len(parts) < 3
                    and name_version_local_counts[key] != 1
                ):
                    errors.append(
                        f"{pkg_label}: dependency {dep!r} is missing a source "
                        f"qualifier (appears {name_version_counts[key]} "
                        f"times with the same version in Cargo.lock)"
                    )

    return errors


class CargoLockIntegrityTests(unittest.TestCase):
    def test_repository_cargo_lock_has_no_ambiguous_dependencies(self):
        lockfile_data = tomllib.loads(CARGO_LOCK.read_text(encoding="utf-8"))
        self.assertGreater(len(lockfile_data.get("package", [])), 0)
        errors = find_ambiguous_lockfile_dependencies(lockfile_data)
        self.assertEqual(
            errors,
            [],
            "Found ambiguous Cargo.lock dependency entries:\n" + "\n".join(errors),
        )

    def test_repository_cargo_lock_excludes_libp2p_umbrella_and_vulnerable_hickory(self):
        lockfile_data = tomllib.loads(CARGO_LOCK.read_text(encoding="utf-8"))
        self.assertGreater(len(lockfile_data.get("package", [])), 0)
        errors = find_forbidden_lockfile_packages(lockfile_data)
        self.assertEqual(
            errors,
            [],
            "Found forbidden Cargo.lock package entries:\n" + "\n".join(errors),
        )

    def test_repository_cargo_lock_excludes_vulnerable_crates(self):
        lockfile_data = tomllib.loads(CARGO_LOCK.read_text(encoding="utf-8"))
        self.assertGreater(len(lockfile_data.get("package", [])), 0)
        errors = find_forbidden_lockfile_packages(lockfile_data)
        self.assertEqual(
            errors,
            [],
            "Found vulnerable Cargo.lock package entries:\n" + "\n".join(errors),
        )

    def test_repository_cargo_lock_single_sha_per_git_repo_and_no_dot_git(self):
        lockfile_data = tomllib.loads(CARGO_LOCK.read_text(encoding="utf-8"))
        self.assertGreater(len(lockfile_data.get("package", [])), 0)
        errors = check_lockfile_git_repo_sha_uniqueness(lockfile_data)
        self.assertEqual(
            errors,
            [],
            "Found multi-SHA git pins or non-canonical `.git` URLs in Cargo.lock:\n"
            + "\n".join(errors),
        )

    def test_all_active_cargo_locks_single_sha_per_git_repo_and_manifest_parity(self):
        active_locks = iter_active_cargo_locks(REPO_ROOT)
        rel_locks = [lock_path.relative_to(REPO_ROOT).as_posix() for lock_path in active_locks]
        self.assertGreaterEqual(
            len(active_locks), 8, f"Expected >= 8 active lockfiles: {rel_locks}"
        )
        for required_lock in (
            "Cargo.lock",
            "prover/Cargo.lock",
            "p2p/crates/common/arkhe-zkvm-guest/Cargo.lock",
        ):
            self.assertIn(required_lock, rel_locks)

        errors: list[str] = []
        for lock_path in active_locks:
            rel_lock = lock_path.relative_to(REPO_ROOT).as_posix()
            manifest_path = lock_path.with_name("Cargo.toml")
            if not manifest_path.is_file():
                errors.append(f"{rel_lock}: missing companion Cargo.toml")
                continue

            lockfile_data = tomllib.loads(lock_path.read_text(encoding="utf-8"))
            manifest_data = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
            self.assertGreater(
                len(lockfile_data.get("package", [])),
                0,
                f"{rel_lock} contains no [[package]] entries",
            )

            authorized_patch_tags, _ = extract_manifest_git_policy(manifest_data)
            for err in check_lockfile_git_repo_sha_uniqueness(
                lockfile_data,
                authorized_patch_tags=authorized_patch_tags,
            ):
                errors.append(f"{rel_lock}: {err}")
            for err in check_manifest_lockfile_git_rev_parity(manifest_data, lockfile_data):
                errors.append(f"{rel_lock}: {err}")

        self.assertEqual(
            errors,
            [],
            "Found git SHA uniqueness, `.git` suffix, or manifest rev parity violations across "
            "active Cargo.lock files:\n" + "\n".join(errors),
        )

    def test_multi_tag_patch_policy_and_manifest_rev_parity(self):
        manifest_with_patches = tomllib.loads(
            """
            [package]
            name = "guest"
            version = "0.1.0"

            [dependencies]
            arkhe-pqc-core = { git = "https://github.com/rafael-arkhe/arkhe", rev = "7ea333cf8979b47b8e34f4d5206696229d507df3" }

            [patch.crates-io]
            sha2 = { git = "https://github.com/sp1-patches/RustCrypto-hashes", package = "sha2", tag = "patch-sha2-0.10.8-sp1-4.0.0" }
            sha3 = { git = "https://github.com/sp1-patches/RustCrypto-hashes", package = "sha3", tag = "patch-sha3-0.10.8-sp1-4.0.0" }
            """
        )
        valid_lock = tomllib.loads(
            """
            version = 4

            [[package]]
            name = "arkhe-pqc-core"
            version = "0.2.0"
            source = "git+https://github.com/rafael-arkhe/arkhe?rev=7ea333cf8979b47b8e34f4d5206696229d507df3#7ea333cf8979b47b8e34f4d5206696229d507df3"

            [[package]]
            name = "sha2"
            version = "0.10.8"
            source = "git+https://github.com/sp1-patches/RustCrypto-hashes?tag=patch-sha2-0.10.8-sp1-4.0.0#1f224388fdede7cef649bce0d63876d1a9e3f515"

            [[package]]
            name = "sha3"
            version = "0.10.8"
            source = "git+https://github.com/sp1-patches/RustCrypto-hashes?tag=patch-sha3-0.10.8-sp1-4.0.0#8f6d303c0861ba7e5adcc36207c0f41fe5edaabc"
            """
        )
        authorized_tags, _ = extract_manifest_git_policy(manifest_with_patches)
        self.assertEqual(
            check_lockfile_git_repo_sha_uniqueness(
                valid_lock, authorized_patch_tags=authorized_tags
            ),
            [],
        )
        self.assertEqual(
            check_manifest_lockfile_git_rev_parity(manifest_with_patches, valid_lock),
            [],
        )

        # Without explicit [patch.crates-io] authorization, multi-tag SHAs must fail.
        unauthorized_errors = check_lockfile_git_repo_sha_uniqueness(valid_lock)
        self.assertEqual(len(unauthorized_errors), 1)
        self.assertIn("RustCrypto-hashes", unauthorized_errors[0])

        # rafael-arkhe/* has zero tolerance even if declared under [patch.crates-io].
        arkhe_patch_manifest = tomllib.loads(
            """
            [patch.crates-io]
            arkhe-a = { git = "https://github.com/rafael-arkhe/arkhe", tag = "t1" }
            arkhe-b = { git = "https://github.com/rafael-arkhe/arkhe", tag = "t2" }
            """
        )
        arkhe_multi_tag_lock = tomllib.loads(
            """
            version = 4

            [[package]]
            name = "arkhe-a"
            version = "0.1.0"
            source = "git+https://github.com/rafael-arkhe/arkhe?tag=t1#1111111111111111111111111111111111111111"

            [[package]]
            name = "arkhe-b"
            version = "0.1.0"
            source = "git+https://github.com/rafael-arkhe/arkhe?tag=t2#2222222222222222222222222222222222222222"
            """
        )
        arkhe_tags, _ = extract_manifest_git_policy(arkhe_patch_manifest)
        self.assertEqual(arkhe_tags, set())
        arkhe_errors = check_lockfile_git_repo_sha_uniqueness(
            arkhe_multi_tag_lock, authorized_patch_tags=arkhe_tags
        )
        self.assertEqual(len(arkhe_errors), 1)
        self.assertIn("multiple SHAs", arkhe_errors[0])

        # Manifest rev != lockfile rev drift must fail.
        drifted_lock = tomllib.loads(
            """
            version = 4

            [[package]]
            name = "arkhe-pqc-core"
            version = "0.2.0"
            source = "git+https://github.com/rafael-arkhe/arkhe?rev=3ee91a556caa1c2cf21b193ba73d2ec3671de292#3ee91a556caa1c2cf21b193ba73d2ec3671de292"
            """
        )
        drift_errors = check_manifest_lockfile_git_rev_parity(manifest_with_patches, drifted_lock)
        self.assertEqual(len(drift_errors), 1)
        self.assertIn("7ea333cf8979b47b8e34f4d5206696229d507df3", drift_errors[0])
        self.assertIn("3ee91a556caa1c2cf21b193ba73d2ec3671de292", drift_errors[0])

    def test_rejects_multi_sha_per_git_repo_and_dot_git_suffix(self):
        invalid_sample = tomllib.loads(
            """
            version = 4

            [[package]]
            name = "arkhe-mmr"
            version = "0.1.0"
            source = "git+https://github.com/rafael-arkhe/arkhe?rev=1111111111111111111111111111111111111111#1111111111111111111111111111111111111111"

            [[package]]
            name = "arkhe-pqc-core"
            version = "0.1.0"
            source = "git+https://github.com/rafael-arkhe/arkhe.git?rev=2222222222222222222222222222222222222222#2222222222222222222222222222222222222222"
            """
        )
        errors = check_lockfile_git_repo_sha_uniqueness(invalid_sample)
        self.assertEqual(len(errors), 2)
        joined = "\n".join(errors)
        self.assertIn("`.git`", joined)
        self.assertIn("multiple SHAs", joined)
        self.assertIn("https://github.com/rafael-arkhe/arkhe", joined)

        clean_sample = tomllib.loads(
            """
            version = 4

            [[package]]
            name = "arkhe-mmr"
            version = "0.1.0"
            source = "git+https://github.com/rafael-arkhe/arkhe?rev=1111111111111111111111111111111111111111#1111111111111111111111111111111111111111"

            [[package]]
            name = "arkhe-pqc-core"
            version = "0.1.0"
            source = "git+https://github.com/rafael-arkhe/arkhe?rev=1111111111111111111111111111111111111111#1111111111111111111111111111111111111111"
            """
        )
        self.assertEqual(check_lockfile_git_repo_sha_uniqueness(clean_sample), [])

    def test_rejects_vulnerable_lru_and_crypto_bigint_versions(self):
        vulnerable_sample = tomllib.loads(
            """
            version = 4

            [[package]]
            name = "lru"
            version = "0.12.5"

            [[package]]
            name = "crypto-bigint"
            version = "0.5.5"
            """
        )
        errors = find_forbidden_lockfile_packages(vulnerable_sample)
        self.assertEqual(len(errors), 2)
        self.assertIn("lru 0.12.5", errors[0])
        self.assertIn("crypto-bigint 0.5.5", errors[1])

        clean_sample = tomllib.loads(
            """
            version = 4

            [[package]]
            name = "lru"
            version = "0.19.2"

            [[package]]
            name = "crypto-bigint"
            version = "0.7.12"
            """
        )
        self.assertEqual(find_forbidden_lockfile_packages(clean_sample), [])

    def test_rejects_libp2p_umbrella_and_old_hickory_versions(self):
        vulnerable_sample = tomllib.loads(
            """
            version = 4

            [[package]]
            name = "libp2p"
            version = "0.56.0"

            [[package]]
            name = "hickory-proto"
            version = "0.25.2"

            [[package]]
            name = "hickory-resolver"
            version = "0.25.2"
            """
        )
        errors = find_forbidden_lockfile_packages(vulnerable_sample)
        self.assertEqual(len(errors), 3)
        self.assertIn("libp2p 0.56.0", errors[0])
        self.assertIn("hickory-proto 0.25.2", errors[1])
        self.assertIn("hickory-resolver 0.25.2", errors[2])

        clean_sample = tomllib.loads(
            """
            version = 4

            [[package]]
            name = "libp2p-swarm"
            version = "0.47.0"

            [[package]]
            name = "hickory-proto"
            version = "0.26.4"

            [[package]]
            name = "hickory-resolver"
            version = "0.26.4"
            """
        )
        self.assertEqual(find_forbidden_lockfile_packages(clean_sample), [])

    def test_rejects_malachite_lgpl_crates(self):
        lgpl_sample = tomllib.loads(
            """
            version = 4

            [[package]]
            name = "malachite"
            version = "0.4.22"

            [[package]]
            name = "malachite-base"
            version = "0.4.22"

            [[package]]
            name = "malachite-float"
            version = "0.4.22"

            [[package]]
            name = "malachite-nz"
            version = "0.4.22"

            [[package]]
            name = "malachite-q"
            version = "0.4.22"
            """
        )
        errors = find_forbidden_lockfile_packages(lgpl_sample)
        self.assertEqual(len(errors), 5)
        for crate in (
            "malachite 0.4.22",
            "malachite-base 0.4.22",
            "malachite-float 0.4.22",
            "malachite-nz 0.4.22",
            "malachite-q 0.4.22",
        ):
            self.assertTrue(
                any(crate in err for err in errors),
                f"Expected error mentioning {crate}, got: {errors}",
            )

    def test_accepts_qualified_multi_version_and_unqualified_single_version_entries(
        self,
    ):
        sample = tomllib.loads(
            """
            version = 4

            [[package]]
            name = "arkhe-verify-core"
            version = "0.1.0"
            dependencies = [
             "blake3",
             "const-oid 0.9.6",
             "der 0.7.10",
             "ed25519-dalek 2.2.0",
             "spki 0.7.3",
            ]

            [[package]]
            name = "blake3"
            version = "1.8.2"

            [[package]]
            name = "const-oid"
            version = "0.9.6"

            [[package]]
            name = "const-oid"
            version = "0.10.3"

            [[package]]
            name = "der"
            version = "0.7.10"

            [[package]]
            name = "der"
            version = "0.8.3"

            [[package]]
            name = "ed25519-dalek"
            version = "2.2.0"

            [[package]]
            name = "ed25519-dalek"
            version = "3.0.0"

            [[package]]
            name = "spki"
            version = "0.7.3"

            [[package]]
            name = "spki"
            version = "0.8.1"
            """
        )
        self.assertEqual(find_ambiguous_lockfile_dependencies(sample), [])

    def test_rejects_unqualified_dependency_for_multi_version_package(self):
        sample = tomllib.loads(
            """
            version = 4

            [[package]]
            name = "arkhe-barrier"
            version = "0.1.0"
            dependencies = [
             "blake3",
             "ed25519-dalek",
            ]

            [[package]]
            name = "blake3"
            version = "1.8.2"

            [[package]]
            name = "ed25519-dalek"
            version = "2.2.0"

            [[package]]
            name = "ed25519-dalek"
            version = "3.0.0"
            """
        )
        errors = find_ambiguous_lockfile_dependencies(sample)
        self.assertEqual(len(errors), 1)
        self.assertIn("arkhe-barrier 0.1.0", errors[0])
        self.assertIn("'ed25519-dalek'", errors[0])

    def test_handles_same_package_name_across_different_sources(self):
        unqualified_multi_source = tomllib.loads(
            """
            version = 4

            [[package]]
            name = "consumer"
            version = "0.1.0"
            dependencies = [
             "shared-crate",
            ]

            [[package]]
            name = "shared-crate"
            version = "0.1.0"

            [[package]]
            name = "shared-crate"
            version = "0.2.0"
            source = "registry+https://github.com/rust-lang/crates.io-index"
            """
        )
        errors = find_ambiguous_lockfile_dependencies(unqualified_multi_source)
        self.assertEqual(len(errors), 1)
        self.assertIn("shared-crate", errors[0])

        same_version_multi_source_missing_source = tomllib.loads(
            """
            version = 4

            [[package]]
            name = "consumer"
            version = "0.1.0"
            dependencies = [
             "shared-crate 0.1.0",
            ]

            [[package]]
            name = "shared-crate"
            version = "0.1.0"
            source = "git+https://example.com/shared-crate.git#abc123"

            [[package]]
            name = "shared-crate"
            version = "0.1.0"
            source = "registry+https://github.com/rust-lang/crates.io-index"
            """
        )
        errors = find_ambiguous_lockfile_dependencies(same_version_multi_source_missing_source)
        self.assertEqual(len(errors), 1)
        self.assertIn("missing a source qualifier", errors[0])

        same_version_local_and_external_qualified = tomllib.loads(
            """
            version = 4

            [[package]]
            name = "local-consumer"
            version = "0.1.0"
            dependencies = [
             "shared-crate 0.1.0",
            ]

            [[package]]
            name = "external-consumer"
            version = "0.1.0"
            dependencies = [
             "shared-crate 0.1.0 (registry+https://github.com/rust-lang/crates.io-index)",
            ]

            [[package]]
            name = "shared-crate"
            version = "0.1.0"

            [[package]]
            name = "shared-crate"
            version = "0.1.0"
            source = "registry+https://github.com/rust-lang/crates.io-index"
            """
        )
        self.assertEqual(
            find_ambiguous_lockfile_dependencies(same_version_local_and_external_qualified),
            [],
        )

        same_version_multi_source_qualified = tomllib.loads(
            """
            version = 4

            [[package]]
            name = "consumer"
            version = "0.1.0"
            dependencies = [
             "shared-crate 0.1.0 (registry+https://github.com/rust-lang/crates.io-index)",
            ]

            [[package]]
            name = "shared-crate"
            version = "0.1.0"

            [[package]]
            name = "shared-crate"
            version = "0.1.0"
            source = "registry+https://github.com/rust-lang/crates.io-index"
            """
        )
        self.assertEqual(
            find_ambiguous_lockfile_dependencies(same_version_multi_source_qualified),
            [],
        )


def extract_check_call_commands(script_source: str) -> list[list[str]]:
    """Return tokenized command lists from subprocess.check_call(...) calls."""
    tree = ast.parse(script_source)
    commands: list[list[str]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if (
            isinstance(func, ast.Attribute)
            and isinstance(func.value, ast.Name)
            and func.value.id == "subprocess"
            and func.attr == "check_call"
            and node.args
            and isinstance(node.args[0], ast.List)
        ):
            tokens: list[str] = []
            for elt in node.args[0].elts:
                if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                    tokens.append(elt.value)
                else:
                    tokens.append(ast.unparse(elt))
            commands.append(tokens)
    return commands


class WorkspaceManifestAndConformanceTests(unittest.TestCase):
    def test_all_workspace_member_manifests_parse_cleanly(self):
        root_manifest = tomllib.loads(CARGO_TOML.read_text(encoding="utf-8"))
        members = root_manifest.get("workspace", {}).get("members", [])
        self.assertGreater(len(members), 0)

        parse_errors: list[str] = []
        for member in members:
            manifest_path = REPO_ROOT / member / "Cargo.toml"
            if not manifest_path.is_file():
                parse_errors.append(f"{member}: missing Cargo.toml")
                continue
            try:
                tomllib.loads(manifest_path.read_text(encoding="utf-8"))
            except tomllib.TOMLDecodeError as exc:
                parse_errors.append(f"{member}/Cargo.toml: {exc}")

        self.assertEqual(
            parse_errors,
            [],
            "Found invalid workspace Cargo.toml manifests:\n" + "\n".join(parse_errors),
        )

    def test_all_workspace_member_manifests_declare_valid_license(self):
        root_manifest = tomllib.loads(CARGO_TOML.read_text(encoding="utf-8"))
        workspace = root_manifest.get("workspace", {})
        members = workspace.get("members", [])
        self.assertGreater(len(members), 0)

        root_license = workspace.get("package", {}).get("license", "")
        self.assertTrue(
            isinstance(root_license, str) and bool(root_license.strip()),
            "Root Cargo.toml [workspace.package].license must be a non-empty SPDX expression",
        )

        invalid_licenses: list[str] = []
        for member in members:
            manifest_path = REPO_ROOT / member / "Cargo.toml"
            manifest = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
            pkg = manifest.get("package", {})
            pkg_license = pkg.get("license")
            pkg_license_file = pkg.get("license-file")

            if isinstance(pkg_license, dict):
                if pkg_license.get("workspace") is not True:
                    invalid_licenses.append(
                        f"{member}/Cargo.toml: invalid license table {pkg_license!r}"
                    )
            elif isinstance(pkg_license, str):
                cleaned = pkg_license.strip()
                if not cleaned or cleaned.upper() in ("NONE", "NOASSERTION"):
                    invalid_licenses.append(f"{member}/Cargo.toml: invalid license {pkg_license!r}")
            elif isinstance(pkg_license_file, str) and pkg_license_file.strip():
                continue
            elif isinstance(pkg_license_file, dict) and pkg_license_file.get("workspace") is True:
                continue
            else:
                invalid_licenses.append(
                    f"{member}/Cargo.toml: missing [package].license (set license.workspace = true)"
                )

        self.assertEqual(
            invalid_licenses,
            [],
            "Found workspace members without a valid license declaration:\n"
            + "\n".join(invalid_licenses),
        )

    def test_cognition_conformance_covers_all_cognition_crates_without_duplicates(self):
        root_manifest = tomllib.loads(CARGO_TOML.read_text(encoding="utf-8"))
        members = root_manifest.get("workspace", {}).get("members", [])
        cognition_crates = []
        for member in members:
            if not member.startswith("cognition/"):
                continue
            manifest = tomllib.loads(
                (REPO_ROOT / member / "Cargo.toml").read_text(encoding="utf-8")
            )
            cognition_crates.append(manifest["package"]["name"])

        self.assertGreater(len(cognition_crates), 0)

        import cognition_conformance as cognition_conformance_mod

        commands = [
            *extract_check_call_commands(COGNITION_CONFORMANCE.read_text(encoding="utf-8")),
            *cognition_conformance_mod.build_cargo_test_commands("cargo"),
        ]
        self.assertGreater(len(commands), 0)

        # Ensure no identical subprocess.check_call commands are duplicated.
        cmd_tuples = [tuple(cmd) for cmd in commands]
        self.assertEqual(
            len(cmd_tuples),
            len(set(cmd_tuples)),
            f"Duplicate subprocess.check_call commands found: {cmd_tuples}",
        )

        # Collect all crates tested via `cargo test -p <crate>` (excluding targeted --test runs).
        tested_cognition_crates: list[str] = []
        runtime_conformance_runs = 0
        python_bridge_builds = 0
        pytest_runs = 0

        for cmd in commands:
            if len(cmd) >= 2 and cmd[0] == "cargo" and cmd[1] == "test":
                if "--test" in cmd and "cognition_conformance" in cmd:
                    runtime_conformance_runs += 1
                    continue
                for idx, token in enumerate(cmd):
                    if token == "-p" and idx + 1 < len(cmd):
                        tested_cognition_crates.append(cmd[idx + 1])
            elif (
                len(cmd) >= 2
                and cmd[0] == "cargo"
                and cmd[1] == "build"
                and "arkhe-python-bridge" in cmd
            ):
                python_bridge_builds += 1
            elif "pytest" in cmd:
                pytest_runs += 1

        self.assertEqual(
            set(cognition_crates) - set(tested_cognition_crates),
            set(),
            "scripts/cognition_conformance.py is missing cognition workspace crates",
        )
        crate_counts = Counter(tested_cognition_crates)
        duplicated_crates = {
            crate: count
            for crate, count in crate_counts.items()
            if crate in cognition_crates and count > 1
        }
        self.assertEqual(
            duplicated_crates,
            {},
            f"Duplicate cognition crate test runs found: {duplicated_crates}",
        )
        self.assertEqual(
            python_bridge_builds,
            1,
            "arkhe-python-bridge should be built exactly once",
        )
        self.assertEqual(
            runtime_conformance_runs,
            1,
            "arkhe-runtime cognition_conformance test should run exactly once",
        )
        self.assertEqual(
            pytest_runs,
            1,
            "Python cognition runtime pytest suite should run exactly once",
        )


class WorkflowAuditTests(unittest.TestCase):
    def test_repository_workflows_pass_audit(self):
        errors = check_cargo_manifests.audit_all_workflows(REPO_ROOT)
        self.assertEqual(
            errors,
            [],
            "Found stale workflow paths or --manifest-path targets:\n" + "\n".join(errors),
        )

    def test_audit_all_workflows_rejects_removed_paths_manifests_and_regexes(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (root / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")
            (wf_dir / "sample.yml").write_text(
                """
name: sample
on:
  pull_request:
    paths:
      - "Cargo.toml"
      - "cognition/arkhe-metacognition-py/**"
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo "python_runtime=$(check_match '^(Cargo\\.toml|kernel/arkhe-agi-lean-bridge/)')"
          maturin build --manifest-path cognition/arkhe-metacognition-py/Cargo.toml
""".lstrip(),
                encoding="utf-8",
            )
            errors = check_cargo_manifests.audit_all_workflows(root)
            self.assertEqual(len(errors), 3, f"Expected 3 errors, got: {errors}")
            joined = "\n".join(errors)
            self.assertIn("cognition/arkhe-metacognition-py/**", joined)
            self.assertIn("cognition/arkhe-metacognition-py/Cargo.toml", joined)
            self.assertIn("kernel/arkhe-agi-lean-bridge", joined)


class WorkflowManifestPathGuardTests(unittest.TestCase):
    def test_repository_workflows_have_valid_manifest_and_filter_paths(self):
        errors = check_cargo_manifests.check_workflow_manifest_paths(REPO_ROOT)
        self.assertEqual(
            errors,
            [],
            "Found nonexistent --manifest-path or paths filter entries in workflows:\n"
            + "\n".join(errors),
        )

    def test_rejects_missing_manifest_path_in_workflow(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "broken.yml").write_text(
                "name: broken\n"
                "jobs:\n"
                "  build:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - run: maturin build --release --manifest-path missing/crate/Cargo.toml\n",
                encoding="utf-8",
            )
            errors = check_cargo_manifests.check_workflow_manifest_paths(root)
            self.assertEqual(len(errors), 1)
            self.assertIn("missing/crate/Cargo.toml", errors[0])

    def test_accepts_external_checkout_manifest_path_only_in_same_job(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "external.yml").write_text(
                """
name: external
jobs:
  harness:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout external tool
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          repository: rafael-arkhe/arkhe
          ref: ae5c14f1c56092dd32eb2ad4d5bb98bb14ec49f6
          path: .adversarial-harness-tools
      - name: Build external tool
        run: |
          cargo build --locked --manifest-path .adversarial-harness-tools/Cargo.toml
          cargo build --locked --manifest-path .adversarial-harness-tools/../missing/Cargo.toml
  other_job:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          path: .same-repo-only
      - run: |
          cargo build --locked --manifest-path .adversarial-harness-tools/Cargo.toml
          cargo build --locked --manifest-path .same-repo-only/Cargo.toml
""".lstrip(),
                encoding="utf-8",
            )
            errors = check_cargo_manifests.check_workflow_manifest_paths(root)
            self.assertEqual(len(errors), 3, f"Expected 3 fail-closed errors, got: {errors}")
            joined = "\n".join(errors)
            self.assertIn(".adversarial-harness-tools/../missing/Cargo.toml", joined)
            self.assertIn(".same-repo-only/Cargo.toml", joined)
            self.assertEqual(joined.count(".adversarial-harness-tools/Cargo.toml"), 1)

    def test_rejects_missing_filter_dir_in_workflow(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (root / "python" / "arkhe-native").mkdir(parents=True)
            (wf_dir / "filters.yml").write_text(
                "name: filters\n"
                "on:\n"
                "  pull_request:\n"
                "    paths:\n"
                '      - "python/arkhe-native/**"\n'
                '      - "cognition/removed-crate/**"\n',
                encoding="utf-8",
            )
            errors = check_cargo_manifests.check_workflow_manifest_paths(root)
            self.assertEqual(len(errors), 1)
            self.assertIn("cognition/removed-crate/**", errors[0])


if __name__ == "__main__":
    unittest.main()
