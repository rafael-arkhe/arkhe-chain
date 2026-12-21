"""Testes de regressão para o linter de migrações SQL zero-downtime."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import check_sql_migrations_zero_downtime as linter  # noqa: E402


class SqlMigrationsZeroDowntimeTests(unittest.TestCase):
    def test_rejects_blocking_index_and_missing_lock_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            repo = Path(tmpdir)
            mig_dir = repo / "apps/arkhe-ask/migrations"
            mig_dir.mkdir(parents=True)
            (mig_dir / "20261220000099_blocking_index.sql").write_text(
                "CREATE INDEX idx_chunks_created ON chunks (created_at);\n",
                encoding="utf-8",
            )

            report = linter.run_lint(repo)
            self.assertEqual(report.status, "failed")
            rules = {v.rule for v in report.violations}
            self.assertIn(linter.RULE_MISSING_LOCK_TIMEOUT, rules)
            self.assertIn(linter.RULE_BLOCKING_CREATE_INDEX, rules)

            # CLI também deve falhar (exit code != 0) e emitir schema JSON válido.
            rc = linter.main(["--repo-root", str(repo), "--format", "json"])
            self.assertEqual(rc, 1)

    def test_rejects_blocking_unique_index_add_constraint_and_unpaginated_update(self) -> None:
        sql = """
SET lock_timeout = '2s';
CREATE UNIQUE INDEX idx_bad_unique ON chunks (tenant_id, id);
ALTER TABLE chunks ADD CONSTRAINT chunks_text_nonempty CHECK (text <> '');
UPDATE chunks SET text = btrim(text) WHERE text IS NOT NULL;
"""
        violations = linter.lint_sql_content(
            "apps/arkhe-ask/migrations/20261220000100_bad.sql", sql
        )
        rules = {v.rule for v in violations}
        self.assertNotIn(linter.RULE_MISSING_LOCK_TIMEOUT, rules)
        self.assertIn(linter.RULE_BLOCKING_CREATE_INDEX, rules)
        self.assertIn(linter.RULE_BLOCKING_ADD_CONSTRAINT, rules)
        self.assertIn(linter.RULE_UNPAGINATED_UPDATE, rules)

    def test_accepts_zero_downtime_expand_and_contract_migration(self) -> None:
        sql = """
-- Migração segura expand-and-contract
SET LOCAL lock_timeout = '2s';

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_chunks_tenant_id
    ON chunks (tenant_id, id);

CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS idx_chunks_unique_doc
    ON chunks (tenant_id, id);

ALTER TABLE chunks
    ADD CONSTRAINT chunks_text_nonempty CHECK (text <> '') NOT VALID;

WITH batch AS (
    SELECT ctid
    FROM chunks
    WHERE text IS NULL
    LIMIT 1000
)
UPDATE chunks AS c
SET text = ''
FROM batch
WHERE c.ctid = batch.ctid;

-- Falsos positivos que NÃO devem ser bloqueados:
GRANT SELECT, INSERT, UPDATE ON chunks TO arkhe_ask_app;

CREATE OR REPLACE FUNCTION touch_chunk_audit() RETURNS trigger AS $$
BEGIN
    UPDATE chunk_audit SET updated_at = now() WHERE id = NEW.id;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
"""
        violations = linter.lint_sql_content(
            "apps/arkhe-ask/migrations/20261220000101_safe.sql", sql
        )
        self.assertEqual(violations, [])

    def test_repo_historical_allowlist_is_exact_and_clean(self) -> None:
        self.assertEqual(len(linter.HISTORICAL_ARKHE_ASK_MIGRATIONS), 13)
        for rel_path in linter.HISTORICAL_MIGRATIONS_ALLOWLIST:
            self.assertTrue(
                (ROOT / rel_path).is_file(),
                f"Entrada obsoleta na allowlist histórica: {rel_path}",
            )

        report = linter.run_lint(ROOT)
        self.assertEqual(report.status, "ok")
        self.assertEqual(report.violations, [])
        payload = report.to_dict()
        self.assertEqual(payload["schema_version"], linter.SCHEMA_VERSION)
        # Garante serialização JSON limpa.
        json.dumps(payload)


def test_rejects_blocking_index_and_missing_lock_timeout() -> None:
    """Ponto de entrada compatível com pytest (::test_rejects_blocking_index_and_missing_lock_timeout)."""
    SqlMigrationsZeroDowntimeTests().test_rejects_blocking_index_and_missing_lock_timeout()


if __name__ == "__main__":
    unittest.main()
