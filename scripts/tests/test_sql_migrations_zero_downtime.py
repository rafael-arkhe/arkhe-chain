import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import check_sql_migrations_zero_downtime as linter  # noqa: E402

ASK_MIGRATIONS_DIR = ROOT / "apps/arkhe-ask/migrations"
MULTICLOUD_WORKFLOW = ROOT / ".github/workflows/multicloud-validate.yml"


class SqlMigrationsZeroDowntimeTests(unittest.TestCase):
    def test_compliant_zero_downtime_migration_passes(self):
        sql = """
        SET lock_timeout = '5s';

        ALTER TABLE ask_proof_anchors
            ADD COLUMN IF NOT EXISTS audit_epoch BIGINT DEFAULT 0 NOT NULL;

        CREATE INDEX CONCURRENTLY IF NOT EXISTS ask_proof_anchors_audit_epoch_idx
            ON ask_proof_anchors (audit_epoch)
            WHERE audit_epoch > 0;

        DO $$
        DECLARE
            affected INTEGER;
        BEGIN
            LOOP
                UPDATE ask_proof_anchors
                SET audit_epoch = 1
                WHERE ctid = ANY (
                    ARRAY(
                        SELECT ctid FROM ask_proof_anchors
                        WHERE audit_epoch = 0
                        LIMIT 500
                    )
                );
                GET DIAGNOSTICS affected = ROW_COUNT;
                EXIT WHEN affected = 0;
            END LOOP;
        END $$;
        """
        findings = linter.lint_migration_text("20261220000013_safe.sql", sql)
        self.assertEqual(findings, [])

    def test_detects_missing_lock_timeout_non_concurrent_index_and_unpaginated_update(self):
        sql = """
        ALTER TABLE ask_proof_anchors
            ADD COLUMN IF NOT EXISTS bad_col TEXT NOT NULL;

        UPDATE ask_proof_anchors
        SET bad_col = 'x'
        WHERE bad_col IS NULL;

        CREATE UNIQUE INDEX IF NOT EXISTS ask_proof_anchors_bad_idx
            ON ask_proof_anchors (bad_col);
        """
        findings = linter.lint_migration_text("20261220000014_unsafe.sql", sql)
        rules = {f.rule for f in findings}
        self.assertEqual(
            rules,
            {
                "MISSING_LOCK_TIMEOUT",
                "UNSAFE_ADD_NOT_NULL",
                "UNPAGINATED_UPDATE",
                "NON_CONCURRENT_INDEX",
            },
        )

    def test_pragma_opt_out_allows_explicitly_justified_rule(self):
        sql = """
        -- zero-downtime-allow: NON_CONCURRENT_INDEX (tabela recém-criada vazia)
        SET lock_timeout = '3s';
        CREATE TABLE IF NOT EXISTS fresh_table (id BIGINT PRIMARY KEY);
        CREATE INDEX IF NOT EXISTS fresh_table_idx ON fresh_table (id);
        """
        findings = linter.lint_migration_text("20261220000015_opt_out.sql", sql)
        self.assertEqual(findings, [])

    def test_full_audit_without_baseline_reports_exact_legacy_arkhe_ask_debt(self):
        findings = linter.lint_migrations_dir(ASK_MIGRATIONS_DIR, use_baseline=False)
        missing_lt_files = {f.file for f in findings if f.rule == "MISSING_LOCK_TIMEOUT"}
        non_conc_files = {f.file for f in findings if f.rule == "NON_CONCURRENT_INDEX"}
        unpaginated_files = {f.file for f in findings if f.rule == "UNPAGINATED_UPDATE"}

        self.assertEqual(len(missing_lt_files), 13)
        self.assertEqual(len(non_conc_files), 8)
        self.assertEqual(unpaginated_files, {"20261218000011_proof_anchor_leaf_count.sql"})

    def test_default_cli_passes_with_frozen_baseline_and_fails_closed_on_new_violation(self):
        ok_res = subprocess.run(
            [sys.executable, str(ROOT / "scripts/check_sql_migrations_zero_downtime.py")],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(ok_res.returncode, 0, ok_res.stderr or ok_res.stdout)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            (tmp_path / "20261220000099_new_blocking.sql").write_text(
                "CREATE INDEX idx_blocking ON chunks (tenant_id);\n",
                encoding="utf-8",
            )
            fail_res = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts/check_sql_migrations_zero_downtime.py"),
                    "--migrations-dir",
                    str(tmp_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(fail_res.returncode, 1)
            self.assertIn("MISSING_LOCK_TIMEOUT", fail_res.stderr)
            self.assertIn("NON_CONCURRENT_INDEX", fail_res.stderr)

    def test_ci_workflow_enforces_zero_downtime_linter(self):
        wf = MULTICLOUD_WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("scripts/check_sql_migrations_zero_downtime.py", wf)
        self.assertIn("scripts/tests/test_sql_migrations_zero_downtime.py", wf)


if __name__ == "__main__":
    unittest.main()
