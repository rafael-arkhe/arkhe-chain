import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import backup_restore_verify
from live_runtime import wait_ready
from postgres_conformance import SECURITY_GATES, discover_sql_files


class PostgresReadinessTests(unittest.TestCase):
    def test_unix_only_initialization_server_cannot_satisfy_readiness(self):
        probes = []

        def probe(command, **kwargs):
            probes.append(command)
            tcp = "-h" in command and command[command.index("-h") + 1] == "127.0.0.1"
            # The temporary server would accept Unix sockets immediately.
            code = 1 if tcp and len(probes) == 1 else 0
            return subprocess.CompletedProcess(command, code)

        with (
            patch("live_runtime.subprocess.run", side_effect=probe),
            patch("live_runtime.time.sleep"),
        ):
            wait_ready(["docker"])
        self.assertEqual(len(probes), 2)
        self.assertTrue(all("-h" in command for command in probes))

    def test_unavailable_database_remains_a_bounded_failure(self):
        with (
            patch(
                "live_runtime.subprocess.run", return_value=subprocess.CompletedProcess([], 1)
            ) as probe,
            patch("live_runtime.time.sleep"),
        ):
            with self.assertRaises(RuntimeError):
                wait_ready(["docker"])
        self.assertEqual(probe.call_count, 60)

    def test_postgres_conformance_discovers_all_migrations_and_three_security_gates(self):
        sql_root = Path(__file__).resolve().parents[2] / "storage/sql"
        migrations, gates = discover_sql_files(sql_root)
        expected_migrations = sorted((sql_root / "migrations").glob("*.sql"))
        self.assertGreaterEqual(len(expected_migrations), 24)
        self.assertEqual(migrations, expected_migrations)
        self.assertEqual([g.name for g in gates], list(SECURITY_GATES))
        self.assertEqual(len(gates), 3)

    def test_postgres_conformance_fails_closed_on_missing_migrations_or_gates(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "migrations").mkdir()
            (root / "tests/postgres16").mkdir(parents=True)
            with self.assertRaises(SystemExit):
                discover_sql_files(root)
            (root / "migrations/001_init.sql").write_text("-- init\n", encoding="utf-8")
            with self.assertRaises(SystemExit):
                discover_sql_files(root)


class BackupRestoreVerificationTests(unittest.TestCase):
    def test_cli_self_test_passes_end_to_end(self):
        script = Path(__file__).resolve().parents[1] / "backup_restore_verify.py"
        with tempfile.TemporaryDirectory() as tmp:
            report_path = Path(tmp) / "self-test-report.json"
            proc = subprocess.run(
                [sys.executable, str(script), "--self-test", "--output-report", str(report_path)],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["mode"], "self-test")
            self.assertTrue(all(payload["checks"].values()))
            self.assertTrue(report_path.is_file())
            self.assertEqual(json.loads(report_path.read_text(encoding="utf-8")), payload)

    def test_sqlite_backup_and_restore_happy_path_and_manifest_contract(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source_db = root / "source.sqlite"
            backup_file = root / "snapshot.sqlite"
            manifest_file = root / "manifest.json"
            report = backup_restore_verify.run_sqlite_verify(
                source_path=source_db,
                backup_path=backup_file,
                manifest_path=manifest_file,
                work_dir=root / "work",
                min_rows=5,
                seed_smoke=True,
            )
            self.assertTrue(report.ok)
            self.assertEqual(report.source_rows, 5)
            self.assertEqual(report.restored_rows, 5)
            self.assertEqual(report.tables_verified, 2)
            manifest = backup_restore_verify.load_manifest(manifest_file)
            self.assertEqual(manifest.schema, backup_restore_verify.MANIFEST_SCHEMA)
            self.assertEqual(manifest.backup_sha256, report.backup_sha256)
            self.assertEqual(manifest.total_rows, 5)

    def test_restore_fails_closed_on_corrupted_backup_checksum(self):
        script = Path(__file__).resolve().parents[1] / "backup_restore_verify.py"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            backup_file = root / "snapshot.sqlite"
            manifest_file = root / "manifest.json"
            backup_restore_verify.run_sqlite_verify(
                source_path=root / "source.sqlite",
                backup_path=backup_file,
                manifest_path=manifest_file,
                work_dir=root / "work",
                min_rows=5,
                seed_smoke=True,
            )
            corrupted = bytearray(backup_file.read_bytes())
            corrupted[len(corrupted) // 2] ^= 0xFF
            backup_file.write_bytes(bytes(corrupted))

            proc = subprocess.run(
                [
                    sys.executable,
                    str(script),
                    "--engine",
                    "sqlite",
                    "--mode",
                    "restore-only",
                    "--backup-file",
                    str(backup_file),
                    "--manifest",
                    str(manifest_file),
                    "--work-dir",
                    str(root / "work"),
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("FAIL_CLOSED: CHECKSUM_MISMATCH", proc.stderr)

    def test_restore_fails_closed_on_empty_or_truncated_backup(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            backup_file = root / "snapshot.sqlite"
            manifest_file = root / "manifest.json"
            backup_restore_verify.run_sqlite_verify(
                source_path=root / "source.sqlite",
                backup_path=backup_file,
                manifest_path=manifest_file,
                work_dir=root / "work",
                min_rows=5,
                seed_smoke=True,
            )
            original = backup_file.read_bytes()

            truncated = root / "truncated.sqlite"
            truncated.write_bytes(original[: max(1, len(original) // 3)])
            with self.assertRaises(backup_restore_verify.FailClosedVerificationError) as ctx_trunc:
                backup_restore_verify.run_sqlite_restore_only(
                    backup_path=truncated,
                    manifest_path=manifest_file,
                    work_dir=root / "work",
                )
            self.assertEqual(ctx_trunc.exception.code, "SIZE_MISMATCH")

            empty = root / "empty.sqlite"
            empty.write_bytes(b"")
            with self.assertRaises(backup_restore_verify.FailClosedVerificationError) as ctx_empty:
                backup_restore_verify.run_sqlite_restore_only(
                    backup_path=empty,
                    manifest_path=manifest_file,
                    work_dir=root / "work",
                )
            self.assertEqual(ctx_empty.exception.code, "EMPTY_BACKUP")

    def test_restore_fails_closed_on_incomplete_restore_row_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            backup_file = root / "snapshot.sqlite"
            manifest_file = root / "manifest.json"
            backup_restore_verify.run_sqlite_verify(
                source_path=root / "source.sqlite",
                backup_path=backup_file,
                manifest_path=manifest_file,
                work_dir=root / "work",
                min_rows=5,
                seed_smoke=True,
            )
            manifest_data = json.loads(manifest_file.read_text(encoding="utf-8"))
            manifest_data["tables"][0]["row_count"] += 2
            manifest_data["total_rows"] += 2
            manifest_file.write_text(json.dumps(manifest_data, indent=2), encoding="utf-8")

            with self.assertRaises(backup_restore_verify.FailClosedVerificationError) as ctx:
                backup_restore_verify.run_sqlite_restore_only(
                    backup_path=backup_file,
                    manifest_path=manifest_file,
                    work_dir=root / "work",
                )
            self.assertEqual(ctx.exception.code, "RESTORE_PARITY_MISMATCH")

    def test_postgres_engine_verify_and_fail_closed_before_pg_restore(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            backup_file = root / "pg.dump"
            manifest_file = root / "pg-manifest.json"
            invocations: list[list[str]] = []

            def fake_run(command, **kwargs):
                invocations.append(list(command))
                exe = command[0]
                if exe == "pg_dump":
                    out_path = Path(command[command.index("--file") + 1])
                    out_path.write_bytes(b"PGDMP-synthetic-custom-archive-v1")
                    return subprocess.CompletedProcess(command, 0, stdout="", stderr="")
                if exe == "psql":
                    sql = command[-1]
                    if "information_schema.tables" in sql:
                        return subprocess.CompletedProcess(
                            command, 0, stdout="arkhe_backup_smoke_receipts\n", stderr=""
                        )
                    if "row_to_json" in sql:
                        return subprocess.CompletedProcess(
                            command,
                            0,
                            stdout='{"receipt_id":"rcpt-001","seq_no":1}\n',
                            stderr="",
                        )
                    return subprocess.CompletedProcess(command, 0, stdout="", stderr="")
                if exe == "pg_restore":
                    return subprocess.CompletedProcess(command, 0, stdout="", stderr="")
                raise AssertionError(f"Comando inesperado: {command}")

            with patch("backup_restore_verify.subprocess.run", side_effect=fake_run):
                report = backup_restore_verify.run_postgres_verify(
                    source_url="postgresql://postgres:secret_ci_pw@127.0.0.1:5432/arkhe_src",
                    admin_url="postgresql://postgres:secret_ci_pw@127.0.0.1:5432/postgres",
                    backup_path=backup_file,
                    manifest_path=manifest_file,
                    min_rows=1,
                )

            self.assertTrue(report.ok)
            self.assertEqual(report.source_rows, 1)
            self.assertEqual(report.restored_rows, 1)
            manifest_text = manifest_file.read_text(encoding="utf-8")
            self.assertNotIn("secret_ci_pw", manifest_text)
            self.assertTrue(any(cmd[0] == "pg_restore" for cmd in invocations))
            self.assertTrue(any("DROP DATABASE IF EXISTS" in cmd[-1] for cmd in invocations))

            # Corrompe o dump e garante rejeição fail-closed ANTES de chamar pg_restore ou psql
            backup_file.write_bytes(b"PGDMP-corrupted-custom-archive-v1")
            invocations.clear()
            with patch("backup_restore_verify.subprocess.run", side_effect=fake_run):
                with self.assertRaises(backup_restore_verify.FailClosedVerificationError) as ctx:
                    backup_restore_verify.run_postgres_restore_only(
                        admin_url="postgresql://postgres:secret_ci_pw@127.0.0.1:5432/postgres",
                        backup_path=backup_file,
                        manifest_path=manifest_file,
                    )
            self.assertEqual(ctx.exception.code, "CHECKSUM_MISMATCH")
            self.assertEqual(invocations, [])


if __name__ == "__main__":
    unittest.main()
