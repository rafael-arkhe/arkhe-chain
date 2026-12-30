import datetime
import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from check_architecture import (  # noqa: E402
    CONTAINER_TOOLCHAIN_FILES,
    check_container_rust_toolchain_parity,
    check_migration_manifest,
    check_migration_prefixes,
    check_preflight_verifier,
    derive_rust_members,
    discover_migration_dirs,
    function_body,
    has_active_waiver,
    parse_boundary_waivers,
)
from check_architecture_registry import validate_repository  # noqa: E402


def _strip_rust_comments(source: str) -> str:
    """Remove comentários Rust (`//` e `/* ... */` aninhados) preservando strings."""
    out: list[str] = []
    i = 0
    n = len(source)
    block_depth = 0
    in_string = False
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if block_depth > 0:
            if ch == "/" and nxt == "*":
                block_depth += 1
                i += 2
            elif ch == "*" and nxt == "/":
                block_depth -= 1
                i += 2
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
            continue
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(source[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and nxt == "/":
            while i < n and source[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            block_depth = 1
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _split_top_level_commas(text: str) -> list[str]:
    items: list[str] = []
    depth = 0
    start = 0
    for idx, ch in enumerate(text):
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            item = text[start:idx].strip()
            if item:
                items.append(item)
            start = idx + 1
    tail = text[start:].strip()
    if tail:
        items.append(tail)
    return items


def _find_disallowed_arkhe_sql_references(source: str) -> tuple[int, list[str]]:
    """Verifica que toda referência a `arkhe_sql` fique estritamente sob `arkhe_sql::pool`."""
    cleaned = _strip_rust_comments(source)
    allowed_count = 0
    violations: list[str] = []
    for match in re.finditer(r"\barkhe_sql\b", cleaned):
        line_no = cleaned.count("\n", 0, match.start()) + 1
        after = cleaned[match.end() :]
        path_match = re.match(r"\s*::\s*", after)
        if not path_match:
            snippet = cleaned[match.start() : match.start() + 60].splitlines()[0].strip()
            violations.append(f"line {line_no}: bare or aliased arkhe_sql reference: {snippet}")
            continue
        rest = after[path_match.end() :]
        if re.match(r"pool(?:\s*::|\b)", rest):
            allowed_count += 1
            continue
        if rest.startswith("{"):
            depth = 0
            end_idx = -1
            for idx, ch in enumerate(rest):
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        end_idx = idx
                        break
            if end_idx == -1:
                violations.append(f"line {line_no}: unbalanced brace import on arkhe_sql")
                continue
            inner = rest[1:end_idx]
            entries = _split_top_level_commas(inner)
            if not entries:
                violations.append(f"line {line_no}: empty brace import on arkhe_sql")
                continue
            bad_entries = [
                entry
                for entry in entries
                if not re.match(r"^pool(?:\s*::|\s+as\s+[A-Za-z_][A-Za-z0-9_]*$|$)", entry)
            ]
            if bad_entries:
                violations.append(
                    f"line {line_no}: disallowed arkhe_sql import entries: {', '.join(bad_entries)}"
                )
            else:
                allowed_count += len(entries)
            continue
        snippet = rest[:40].splitlines()[0].strip()
        violations.append(f"line {line_no}: disallowed arkhe_sql path: arkhe_sql::{snippet}")
    return allowed_count, violations


class ArchitectureBoundariesTests(unittest.TestCase):
    def test_function_body_extracts_balanced_rust_block_and_handles_missing(self):
        sample = """
        pub fn outer(flag: bool) -> u32 {
            if flag {
                let inner = { 1 + 2 };
                return inner;
            }
            0
        }
        """
        body = function_body(sample, "outer")
        self.assertIsNotNone(body)
        self.assertTrue(body.startswith("{"))
        self.assertTrue(body.endswith("}"))
        self.assertIn("let inner = { 1 + 2 };", body)
        self.assertIsNone(function_body(sample, "missing"))
        self.assertIsNone(function_body("fn broken() { if true {", "broken"))

    def test_architecture_registry_invariants_hold(self):
        arch = json.loads((ROOT / "config/architecture.json").read_text(encoding="utf-8"))
        component_ids = {c["id"] for c in arch["components"]}
        self.assertEqual(len(component_ids), len(arch["components"]))

        # config/architecture.json must not duplicate rust_members; derive them from architecture-registry.toml.
        self.assertNotIn("rust_members", arch)
        comp_paths = [c["path"] for c in arch["components"]]
        for member in derive_rust_members(ROOT) + arch["node_packages"]:
            self.assertTrue(
                any(member == cp or member.startswith(cp + "/") for cp in comp_paths),
                f"unmapped workspace entry in components: {member}",
            )

        # Only the single mediated barrier -> world edge may carry releases_effect: True.
        releasing = [e for e in arch["edges"] if e.get("releases_effect") is True]
        self.assertEqual(
            releasing,
            [
                {
                    "from": "barrier",
                    "to": "world",
                    "carries": "effect",
                    "releases_effect": True,
                    "status": "mediated",
                }
            ],
        )

    def test_check_architecture_script_passes_on_repository(self):
        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts/check_architecture.py")],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertIn("PASS unified architecture", proc.stdout)

    def test_preflight_verifier_guard_passes_on_repository(self):
        self.assertEqual(check_preflight_verifier(ROOT), [])

    def test_preflight_verifier_guard_rejects_duplicate_and_version_drift(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "verification/preflight").mkdir(parents=True)
            (root / "apps/preflight/src").mkdir(parents=True)
            (root / "packages/i18n-pt-br/catalogs").mkdir(parents=True)

            (root / "verification/preflight/arkhe_preflight.py").write_text(
                "#!/usr/bin/env python3\n", encoding="utf-8"
            )
            (root / "verification/preflight/version.json").write_text(
                json.dumps(
                    {
                        "version": "23",
                        "releaseDate": "2026-10-11",
                        "downloadFilename": "arkhe_preflight_v23.py",
                    }
                ),
                encoding="utf-8",
            )
            (root / "apps/preflight/metadata.json").write_text(
                json.dumps({"name": "Arkhe Preflight v23 - Provenance Verifier"}),
                encoding="utf-8",
            )
            (root / "apps/preflight/src/index.html").write_text(
                "<title>Arkhe Preflight v23</title>",
                encoding="utf-8",
            )
            (root / "packages/i18n-pt-br/catalogs/preflight.pt-br.json").write_text(
                json.dumps({"meta.title": "Arkhe Preflight v23 — Verificador"}),
                encoding="utf-8",
            )

            self.assertEqual(check_preflight_verifier(root), [])

            dup = root / "apps/preflight/arkhe_preflight_v99.py"
            dup.write_text("# duplicate\n", encoding="utf-8")
            errors = check_preflight_verifier(root)
            self.assertTrue(any("arkhe_preflight_v99.py" in err for err in errors), errors)
            dup.unlink()

            (root / "apps/preflight/metadata.json").write_text(
                json.dumps({"name": "Arkhe Preflight v21 - Provenance Verifier"}),
                encoding="utf-8",
            )
            errors = check_preflight_verifier(root)
            self.assertTrue(any("apps/preflight/metadata.json" in err for err in errors), errors)

    def test_migration_prefix_uniqueness_passes_on_repository(self):
        migration_dirs = discover_migration_dirs(ROOT)
        rel_dirs = {d.relative_to(ROOT).as_posix() for d in migration_dirs}
        for required in (
            "apps/arkhe-ask/migrations",
            "apps/arkhe-custody/migrations",
            "evidence/aaca-evidence-api/migrations",
            "packaging/core/deploy/cloud/migrations",
            "storage/sql/migrations",
        ):
            self.assertIn(required, rel_dirs)
        for d in migration_dirs:
            self.assertEqual(check_migration_prefixes(d), [], f"prefix errors in {d}")
        self.assertEqual(
            check_migration_prefixes(ROOT / "storage/sql/migrations", require_timestamp=True), []
        )
        self.assertEqual(
            check_migration_prefixes(ROOT / "apps/arkhe-ask/migrations", require_timestamp=True), []
        )
        self.assertEqual(
            check_migration_prefixes(
                ROOT / "apps/arkhe-custody/migrations", require_timestamp=True
            ),
            [],
        )
        self.assertEqual(
            check_migration_prefixes(
                ROOT / "evidence/aaca-evidence-api/migrations", require_timestamp=True
            ),
            [],
        )
        self.assertEqual(
            check_migration_prefixes(
                ROOT / "packaging/core/deploy/cloud/migrations", require_timestamp=True
            ),
            [],
        )

    def test_multi_suite_migration_manifest_fails_closed_on_unregistered_dir_or_drift(self):
        import hashlib

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            suite_dir = root / "storage/sql/migrations"
            suite_dir.mkdir(parents=True)
            sql_file = suite_dir / "20261201000001_init.sql"
            sql_bytes = b"SELECT 1;\n"
            sql_file.write_bytes(sql_bytes)

            (root / "config").mkdir()
            manifest = {
                "schema_version": 2,
                "default_suite": "storage-sql",
                "suites": {
                    "storage-sql": {
                        "directory": "storage/sql/migrations",
                        "migrations": {
                            "20261201000001_init.sql": hashlib.sha256(sql_bytes).hexdigest()
                        },
                    }
                },
            }
            (root / "config/migrations.lock.json").write_text(
                json.dumps(manifest), encoding="utf-8"
            )

            errors, total = check_migration_manifest(root)
            self.assertEqual(errors, [])
            self.assertEqual(total, 1)

            # Adding an unregistered SQL migration directory must fail closed.
            rogue_dir = root / "apps/new-service/migrations"
            rogue_dir.mkdir(parents=True)
            (rogue_dir / "20261201000001_rogue.sql").write_text("SELECT 2;\n", encoding="utf-8")
            errors, _ = check_migration_manifest(root)
            self.assertTrue(
                any(
                    "unregistered SQL migration directory: apps/new-service/migrations" in e
                    for e in errors
                ),
                errors,
            )

    def test_migrations_manifest_passes_on_repository(self):
        arch = json.loads((ROOT / "config/architecture.json").read_text(encoding="utf-8"))
        ignored = {
            (ROOT / item["path"]).resolve()
            for item in arch.get("independent_workspaces", [])
            if (ROOT / item["path"]).exists()
        }
        errors, count = check_migration_manifest(ROOT, ignored_roots=ignored)
        self.assertEqual(errors, [])
        self.assertGreaterEqual(count, 50)

    def test_migrations_manifest_detects_drift_and_collisions(self):
        import hashlib

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mig_dir = root / "apps/demo/migrations"
            mig_dir.mkdir(parents=True)
            (root / "config").mkdir(parents=True)
            m1 = mig_dir / "20261201000001_init.sql"
            m1.write_text("SELECT 1;\n", encoding="utf-8")
            manifest = {
                "schema_version": 2,
                "default_suite": "demo",
                "suites": {
                    "demo": {
                        "directory": "apps/demo/migrations",
                        "migrations": {
                            "20261201000001_init.sql": hashlib.sha256(m1.read_bytes()).hexdigest()
                        },
                    }
                },
            }
            (root / "config/migrations.lock.json").write_text(
                json.dumps(manifest), encoding="utf-8"
            )
            errors, count = check_migration_manifest(root)
            self.assertEqual(errors, [])
            self.assertEqual(count, 1)

            # Mutating a locked migration must trigger checksum drift
            m1.write_text("SELECT 2;\n", encoding="utf-8")
            errors, _ = check_migration_manifest(root)
            self.assertTrue(
                any("differ from locked source identities" in err for err in errors), errors
            )

            # Colliding numeric prefix must be reported alongside manifest mismatch
            m1.write_text("SELECT 1;\n", encoding="utf-8")
            (mig_dir / "20261201000001_collision.sql").write_text("SELECT 3;\n", encoding="utf-8")
            errors, _ = check_migration_manifest(root)
            self.assertTrue(
                any("duplicate migration numeric prefix 20261201000001" in err for err in errors),
                errors,
            )

    def test_cloud_manifest_validator_checks_migration_prefixes(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "validate_cloud_manifests",
            ROOT / "packaging/core/deploy/cloud/validate_cloud_manifests.py",
        )
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        self.assertEqual(
            mod.check_migration_prefixes(ROOT / "packaging/core/deploy/cloud/migrations"),
            [],
        )
        with tempfile.TemporaryDirectory() as tmp:
            migrations_dir = Path(tmp)
            (migrations_dir / "001_first.sql").write_text("SELECT 1;\n", encoding="utf-8")
            (migrations_dir / "001_dup.sql").write_text("SELECT 2;\n", encoding="utf-8")
            errors = mod.check_migration_prefixes(migrations_dir)
            self.assertTrue(
                any("001_first.sql" in e and "001_dup.sql" in e for e in errors),
                errors,
            )

    def test_migration_prefix_uniqueness_rejects_duplicates_and_missing_prefix(self):
        with tempfile.TemporaryDirectory() as tmp:
            migrations_dir = Path(tmp)
            (migrations_dir / "20261212000021_first.sql").write_text(
                "SELECT 1;\n", encoding="utf-8"
            )
            (migrations_dir / "20261212000022_second.sql").write_text(
                "SELECT 2;\n", encoding="utf-8"
            )
            self.assertEqual(check_migration_prefixes(migrations_dir), [])

            dup = migrations_dir / "20261212000021_collision.sql"
            dup.write_text("SELECT 3;\n", encoding="utf-8")
            errors = check_migration_prefixes(migrations_dir)
            self.assertTrue(
                any(
                    "20261212000021" in err
                    and "20261212000021_collision.sql" in err
                    and "20261212000021_first.sql" in err
                    for err in errors
                ),
                errors,
            )
            dup.unlink()

            invalid = migrations_dir / "no_numeric_prefix.sql"
            invalid.write_text("SELECT 4;\n", encoding="utf-8")
            errors = check_migration_prefixes(migrations_dir)
            self.assertTrue(
                any("no_numeric_prefix.sql" in err for err in errors),
                errors,
            )
            invalid.unlink()

            no_sep = migrations_dir / "20261212000023.sql"
            no_sep.write_text("SELECT 5;\n", encoding="utf-8")
            errors = check_migration_prefixes(migrations_dir)
            self.assertTrue(
                any("20261212000023.sql" in err for err in errors),
                errors,
            )

    def test_architecture_registry_rejects_os_mirror_and_agpl_domain_crates(self):
        registry_path = ROOT / "architecture-registry.toml"
        registry = tomllib.loads(registry_path.read_text(encoding="utf-8"))
        canonical_crates = [
            (entry["canonical_path"], name)
            for section in ("reserved_crates", "domain_crates")
            for name, entry in registry.get(section, {}).items()
            if entry.get("owner_repo") == "rafael-arkhe/arkhe-chain"
        ]
        self.assertTrue(canonical_crates)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Create minimal canonical reserved crates for arkhe-chain from architecture-registry.toml
            for rel, name in canonical_crates:
                crate_dir = root / rel
                crate_dir.mkdir(parents=True, exist_ok=True)
                (crate_dir / "Cargo.toml").write_text(
                    f'[package]\nname = "{name}"\nversion = "0.1.0"\n',
                    encoding="utf-8",
                )

            (root / "formal").mkdir(parents=True, exist_ok=True)
            (root / "formal/constitutional_invariants.json").write_bytes(
                (ROOT / "formal/constitutional_invariants.json").read_bytes()
            )

            self.assertEqual(
                validate_repository(root, "rafael-arkhe/arkhe-chain", registry_path),
                [],
            )

            # Adding an os/ directory must fail closed
            os_crate = root / "os/crates/arkhe-os-wormgraph"
            os_crate.mkdir(parents=True)
            (os_crate / "Cargo.toml").write_text(
                '[package]\nname = "arkhe-os-wormgraph"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            errors = validate_repository(root, "rafael-arkhe/arkhe-chain", registry_path)
            self.assertTrue(any("Espelho OS (AGPL-3.0-only)" in e for e in errors), errors)
            self.assertTrue(any("arkhe-os-wormgraph" in e for e in errors), errors)

            # Declaring os as a canonical git submodule pointing to rafael-arkhe/arkhe-os is allowed
            (root / ".gitmodules").write_text(
                '[submodule "os"]\n'
                "\tpath = os\n"
                "\turl = https://github.com/rafael-arkhe/arkhe-os.git\n",
                encoding="utf-8",
            )
            self.assertEqual(
                validate_repository(root, "rafael-arkhe/arkhe-chain", registry_path),
                [],
            )

    def test_boundary_waivers_accept_valid_active_entry_and_scope_narrowly(self):
        arch = {
            "boundary_waivers": [
                {
                    "id": "waiver-rfc3161-time",
                    "path": "verification/crates/arkhe-verify-core/src/rfc3161.rs",
                    "owner": "@arkhe-verification",
                    "reason": "Tracked follow-up refactor to replace std::time::Duration",
                    "expires_on": "2027-03-16",
                    "rule": "pure_verifier",
                    "detail": "std::time",
                }
            ]
        }
        waivers, errors = parse_boundary_waivers(arch, today=datetime.date(2026, 12, 17))
        self.assertEqual(errors, [])
        self.assertEqual(len(waivers), 1)
        self.assertTrue(
            has_active_waiver(
                waivers,
                rule="pure_verifier",
                path="verification/crates/arkhe-verify-core/src/rfc3161.rs",
                detail="std::time",
            )
        )
        # Different token or different file must NOT be waived.
        self.assertFalse(
            has_active_waiver(
                waivers,
                rule="pure_verifier",
                path="verification/crates/arkhe-verify-core/src/rfc3161.rs",
                detail="std::fs",
            )
        )
        self.assertFalse(
            has_active_waiver(
                waivers,
                rule="pure_verifier",
                path="verification/crates/arkhe-verify-core/src/other.rs",
                detail="std::time",
            )
        )

    def test_boundary_waivers_fail_closed_when_expired_or_malformed(self):
        # Missing expires_on (permanent waiver attempt) must fail closed.
        waivers, errors = parse_boundary_waivers(
            {
                "boundary_waivers": [
                    {
                        "id": "waiver-no-expiry",
                        "path": "kernel/arkhe-kernel/src/lib.rs",
                        "owner": "@arkhe-kernel",
                        "reason": "Attempted permanent waiver",
                    }
                ]
            },
            today=datetime.date(2026, 12, 17),
        )
        self.assertEqual(waivers, [])
        self.assertTrue(any("expires_on" in e for e in errors), errors)

        # Malformed expires_on format must fail closed.
        waivers, errors = parse_boundary_waivers(
            {
                "boundary_waivers": [
                    {
                        "id": "waiver-bad-date",
                        "path": "kernel/arkhe-kernel/src/lib.rs",
                        "owner": "@arkhe-kernel",
                        "reason": "Malformed date",
                        "expires_on": "2027/03/16",
                    }
                ]
            },
            today=datetime.date(2026, 12, 17),
        )
        self.assertEqual(waivers, [])
        self.assertTrue(any("YYYY-MM-DD" in e for e in errors), errors)

        # Expired waiver (today > expires_on) must fail closed.
        waivers, errors = parse_boundary_waivers(
            {
                "boundary_waivers": [
                    {
                        "id": "waiver-expired",
                        "path": "kernel/arkhe-kernel/src/lib.rs",
                        "owner": "@arkhe-kernel",
                        "reason": "Past sunset date",
                        "expires_on": "2026-12-01",
                    }
                ]
            },
            today=datetime.date(2026, 12, 17),
        )
        self.assertEqual(waivers, [])
        self.assertTrue(
            any("expired boundary waiver" in e and "waiver-expired" in e for e in errors),
            errors,
        )

        # Duplicate id, unknown rule, and path traversal must all fail closed.
        waivers, errors = parse_boundary_waivers(
            {
                "boundary_waivers": [
                    {
                        "id": "dup-id",
                        "path": "../outside.rs",
                        "owner": "@arkhe",
                        "reason": "Bad path",
                        "expires_on": "2027-03-16",
                        "rule": "nonexistent_rule",
                    },
                    {
                        "id": "dup-id",
                        "path": "kernel/arkhe-kernel/src/lib.rs",
                        "owner": "@arkhe",
                        "reason": "Duplicate id",
                        "expires_on": "2027-03-16",
                    },
                ]
            },
            today=datetime.date(2026, 12, 17),
        )
        self.assertEqual(waivers, [])
        self.assertTrue(any("invalid relative path" in e for e in errors), errors)
        self.assertTrue(any("unknown waiver rule" in e for e in errors), errors)
        self.assertTrue(any("duplicate boundary waiver id" in e for e in errors), errors)

    def test_check_architecture_cli_fails_closed_with_exit_1_when_waivers_expired(self):
        arch = json.loads((ROOT / "config/architecture.json").read_text(encoding="utf-8"))
        if not arch.get("boundary_waivers"):
            # Even with empty waivers, invalid ARKHE_WAIVER_TODAY must fail closed with exit 1.
            env = os.environ.copy()
            env["ARKHE_WAIVER_TODAY"] = "not-a-date"
            proc = subprocess.run(
                [sys.executable, str(ROOT / "scripts/check_architecture.py")],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1, msg=proc.stdout + proc.stderr)
            self.assertIn("invalid ARKHE_WAIVER_TODAY", proc.stdout + proc.stderr)
            return

        # Far-future date past every waiver's expires_on must fail closed with exit code 1.
        env = os.environ.copy()
        env["ARKHE_WAIVER_TODAY"] = "2099-01-01"
        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts/check_architecture.py")],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 1, msg=proc.stdout + proc.stderr)
        self.assertIn("expired boundary waiver", proc.stdout + proc.stderr)

    def test_arkhe_state_restricts_arkhe_sql_usage_to_pool_only(self):
        """Preserva resume-is-not-history sob o waiver waiver-arkhe-state-sql-pool-env-guard."""
        arch = json.loads((ROOT / "config/architecture.json").read_text(encoding="utf-8"))
        waivers = [
            w
            for w in arch.get("boundary_waivers", [])
            if w.get("id") == "waiver-arkhe-state-sql-pool-env-guard"
        ]
        self.assertEqual(
            len(waivers),
            1,
            "Expected active waiver-arkhe-state-sql-pool-env-guard in config/architecture.json",
        )
        waiver = waivers[0]
        self.assertEqual(waiver.get("rule"), "dependency_wall")
        self.assertEqual(waiver.get("path"), "state/arkhe-state/Cargo.toml")
        self.assertEqual(waiver.get("detail"), "arkhe-sql")
        self.assertEqual(waiver.get("expires_on"), "2027-06-30")

        src_dir = ROOT / "state/arkhe-state/src"
        rs_files = sorted(src_dir.rglob("*.rs"))
        self.assertTrue(rs_files, f"No Rust source files found under {src_dir}")

        total_pool_refs = 0
        violations: list[str] = []
        for rs_file in rs_files:
            rel = rs_file.relative_to(ROOT).as_posix()
            allowed_count, file_violations = _find_disallowed_arkhe_sql_references(
                rs_file.read_text(encoding="utf-8")
            )
            total_pool_refs += allowed_count
            for violation in file_violations:
                violations.append(f"{rel}:{violation}")

        self.assertGreater(
            total_pool_refs,
            0,
            "Expected state/arkhe-state/src to reference arkhe_sql::pool",
        )
        self.assertEqual(
            violations,
            [],
            "state/arkhe-state/src must only reference arkhe_sql::pool "
            "(never append_only, mmr, repositories, projections, rls, or idempotency): "
            + "; ".join(violations),
        )

    def test_arkhe_state_sql_pool_guard_rejects_history_and_bypass_imports(self):
        valid_source = """
        // Comentário citando arkhe_sql::append_only não deve causar falso positivo.
        /* Bloco /* aninhado */ citando arkhe_sql::mmr */
        use arkhe_sql::pool::RuntimeDbEnv;
        use arkhe_sql::pool::{PgPoolConfig, ENV_ARKHE_ENV};
        use arkhe_sql::{pool, pool::PgPoolConfig as Cfg};

        fn ok() {
            let _ = arkhe_sql::pool::RuntimeDbEnv::from_env();
        }
        """
        allowed_count, violations = _find_disallowed_arkhe_sql_references(valid_source)
        self.assertEqual(violations, [])
        self.assertEqual(allowed_count, 5)

        forbidden_cases = [
            "use arkhe_sql::append_only::EventLog;",
            "use arkhe_sql::mmr::MmrStore;",
            "use arkhe_sql::repositories::WorkRepo;",
            "use arkhe_sql::projections::StateProjection;",
            "use arkhe_sql::rls::TenantContext;",
            "use arkhe_sql::idempotency::IdempotencyStore;",
            "use arkhe_sql::{pool, append_only};",
            "use arkhe_sql::{self, pool};",
            "use arkhe_sql::*;",
            "use arkhe_sql as sql;",
            "extern crate arkhe_sql;",
            "let _ = arkhe_sql::pool_extra::foo();",
        ]
        for snippet in forbidden_cases:
            with self.subTest(snippet=snippet):
                _, snippet_violations = _find_disallowed_arkhe_sql_references(snippet)
                self.assertTrue(
                    snippet_violations,
                    f"Guard failed to reject disallowed arkhe_sql reference: {snippet}",
                )

    def test_container_rust_toolchain_parity_passes_and_rejects_drift(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "validate_cloud_manifests_toolchain",
            ROOT / "packaging/core/deploy/cloud/validate_cloud_manifests.py",
        )
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        # Real repository must pass both validators.
        self.assertEqual(check_container_rust_toolchain_parity(ROOT), [])
        self.assertEqual(mod.check_container_rust_toolchain_parity(ROOT), [])

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "rust-toolchain.toml").write_text(
                '[toolchain]\nchannel = "1.100.1"\n', encoding="utf-8"
            )
            for rel_path in CONTAINER_TOOLCHAIN_FILES:
                target = root / rel_path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(
                    "FROM docker.io/library/rust:1.100.1-bookworm AS build\n",
                    encoding="utf-8",
                )
            self.assertEqual(check_container_rust_toolchain_parity(root), [])
            self.assertEqual(mod.check_container_rust_toolchain_parity(root), [])

            # Mutate one Dockerfile to 1.96-bookworm; both validators must fail closed.
            drifted = root / "packaging/core/deploy/Dockerfile"
            drifted.write_text("FROM rust:1.96.0-bookworm AS build\n", encoding="utf-8")
            arch_errors = check_container_rust_toolchain_parity(root)
            cloud_errors = mod.check_container_rust_toolchain_parity(root)
            self.assertTrue(
                any(
                    "packaging/core/deploy/Dockerfile" in e and "1.96.0-bookworm" in e
                    for e in arch_errors
                ),
                arch_errors,
            )
            self.assertTrue(
                any(
                    "packaging/core/deploy/Dockerfile" in e and "1.96.0-bookworm" in e
                    for e in cloud_errors
                ),
                cloud_errors,
            )


if __name__ == "__main__":
    unittest.main()
