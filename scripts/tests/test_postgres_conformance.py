import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import postgres_conformance


class PostgresConformanceTests(unittest.TestCase):
    def test_applies_all_sorted_migrations_and_three_security_gates(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            migrations_dir = root / "migrations"
            gates_dir = root / "tests" / "postgres16"
            migrations_dir.mkdir(parents=True)
            gates_dir.mkdir(parents=True)

            expected_migrations = [f"202610170000{i:02d}_m{i}.sql" for i in range(1, 20)]
            for name in expected_migrations:
                (migrations_dir / name).write_text(f"-- {name}\n", encoding="utf-8")

            expected_gates = [
                "phase1_security_gates.sql",
                "bugbounty_security_gates.sql",
                "billing_security_gates.sql",
            ]
            for name in expected_gates:
                (gates_dir / name).write_text(f"-- {name}\n", encoding="utf-8")

            applied_payloads = []

            def fake_run(cmd, input=None, check=False):
                applied_payloads.append(input.decode("utf-8"))
                return subprocess.CompletedProcess(cmd, 0)

            argv = [
                "postgres_conformance.py",
                "--engine",
                "docker",
                "--container",
                "pg16",
                "--sql-root",
                str(root),
            ]
            with (
                patch.object(sys, "argv", argv),
                patch("postgres_conformance.subprocess.check_output", return_value="160004\n"),
                patch("postgres_conformance.subprocess.run", side_effect=fake_run),
            ):
                postgres_conformance.main()

            # First call creates the isolated database, followed by 19 migrations and 3 gates.
            self.assertEqual(
                len(applied_payloads), 1 + len(expected_migrations) + len(expected_gates)
            )
            self.assertTrue(applied_payloads[0].startswith("CREATE DATABASE arkhe_conformance_"))
            expected_scripts = [f"-- {name}\n" for name in expected_migrations + expected_gates]
            self.assertEqual(applied_payloads[1:], expected_scripts)

    def test_fails_when_migrations_directory_is_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "migrations").mkdir(parents=True)
            gates_dir = root / "tests" / "postgres16"
            gates_dir.mkdir(parents=True)
            for name in (
                "phase1_security_gates.sql",
                "bugbounty_security_gates.sql",
                "billing_security_gates.sql",
            ):
                (gates_dir / name).write_text("-- gate\n", encoding="utf-8")

            argv = [
                "postgres_conformance.py",
                "--engine",
                "docker",
                "--container",
                "pg16",
                "--sql-root",
                str(root),
            ]
            with (
                patch.object(sys, "argv", argv),
                patch("postgres_conformance.subprocess.check_output", return_value="160004\n"),
            ):
                with self.assertRaises(SystemExit) as ctx:
                    postgres_conformance.main()
            self.assertIn("no arkhe-sql migrations found", str(ctx.exception))

    def test_fails_when_billing_security_gate_is_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "migrations").mkdir(parents=True)
            (root / "migrations" / "01_init.sql").write_text("-- init\n", encoding="utf-8")
            gates_dir = root / "tests" / "postgres16"
            gates_dir.mkdir(parents=True)
            for name in ("phase1_security_gates.sql", "bugbounty_security_gates.sql"):
                (gates_dir / name).write_text("-- gate\n", encoding="utf-8")

            argv = [
                "postgres_conformance.py",
                "--engine",
                "docker",
                "--container",
                "pg16",
                "--sql-root",
                str(root),
            ]
            with (
                patch.object(sys, "argv", argv),
                patch("postgres_conformance.subprocess.check_output", return_value="160004\n"),
            ):
                with self.assertRaises(SystemExit) as ctx:
                    postgres_conformance.main()
            self.assertIn("billing_security_gates.sql", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
