"""Testes de regressão para o linter de migrações SQL zero-downtime."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unicodedata
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import check_sql_migrations_zero_downtime as linter  # noqa: E402

ASK_MIGRATIONS_DIR = ROOT / "apps" / "arkhe-ask" / "migrations"
ASK_SRC_DIR = ROOT / "apps" / "arkhe-ask" / "src"
MULTICLOUD_WORKFLOW = ROOT / ".github/workflows/multicloud-validate.yml"

CREATE_OUTBOX_PARTIAL_IDX_RE = re.compile(
    r"CREATE\s+INDEX\s+(?:CONCURRENTLY\s+)?(?:IF\s+NOT\s+EXISTS\s+)?(?P<name>[a-zA-Z0-9_]+)\s+"
    r"ON\s+ask_verified_outbox\b[^;]*?WHERE\s+published_at\s+IS\s+NULL",
    re.IGNORECASE | re.DOTALL,
)
DROP_IDX_CONCURRENTLY_RE = re.compile(
    r"DROP\s+INDEX\s+CONCURRENTLY\s+(?:IF\s+EXISTS\s+)?(?P<name>[a-zA-Z0-9_]+)",
    re.IGNORECASE,
)


class SqlMigrationsZeroDowntimeTests(unittest.TestCase):
    def _sorted_migrations(self) -> list[Path]:
        files = sorted(ASK_MIGRATIONS_DIR.glob("*.sql"))
        self.assertTrue(files, f"no SQL migrations found in {ASK_MIGRATIONS_DIR}")
        return files

    def test_outbox_retains_only_canonical_partial_index(self) -> None:
        active_partial_indexes: set[str] = set()
        concurrently_dropped: dict[str, Path] = {}

        for path in self._sorted_migrations():
            sql = path.read_text(encoding="utf-8")
            for match in CREATE_OUTBOX_PARTIAL_IDX_RE.finditer(sql):
                active_partial_indexes.add(match.group("name"))
            for match in DROP_IDX_CONCURRENTLY_RE.finditer(sql):
                name = match.group("name")
                concurrently_dropped[name] = path
                active_partial_indexes.discard(name)

        self.assertIn("ask_verified_pending_idx", concurrently_dropped)
        self.assertIn("ask_verified_outbox_claimable_idx", concurrently_dropped)
        self.assertIn("ask_verified_claimable_idx", concurrently_dropped)
        legacy_drop_path = concurrently_dropped["ask_verified_claimable_idx"]
        legacy_drop_first_line = (
            legacy_drop_path.read_text(encoding="utf-8").splitlines()[0].strip().lower()
        )
        self.assertEqual(
            legacy_drop_first_line,
            "-- no-transaction",
            f"{legacy_drop_path.name} drops ask_verified_claimable_idx CONCURRENTLY and must begin with '-- no-transaction'",
        )
        self.assertEqual(
            active_partial_indexes,
            {"ask_verified_claimable_custody_idx"},
            "ask_verified_outbox must retain only ask_verified_claimable_custody_idx as active published_at IS NULL partial index",
        )

    def test_concurrent_index_drops_disable_transactions(self) -> None:
        concurrent_files = []
        for path in self._sorted_migrations():
            sql = path.read_text(encoding="utf-8")
            if "CONCURRENTLY" in sql.upper():
                concurrent_files.append(path)
                first_line = sql.splitlines()[0].strip().lower()
                self.assertEqual(
                    first_line,
                    "-- no-transaction",
                    f"{path.name} uses CONCURRENTLY and must begin with '-- no-transaction'",
                )
        self.assertGreaterEqual(
            len(concurrent_files),
            3,
            "expected at least 3 zero-downtime CONCURRENTLY migrations",
        )

    def test_dead_outbox_lease_columns_dropped_and_unreferenced_in_src(self) -> None:
        for rs_file in ASK_SRC_DIR.rglob("*.rs"):
            content = rs_file.read_text(encoding="utf-8")
            self.assertNotIn(
                "lease_expires_at",
                content,
                f"dead column lease_expires_at still referenced in {rs_file}",
            )
            self.assertNotIn(
                "lease_owner",
                content,
                f"dead column lease_owner still referenced in {rs_file}",
            )

        drop_migration = ASK_MIGRATIONS_DIR / "20261220000015_outbox_drop_orphan_lease_columns.sql"
        self.assertTrue(drop_migration.exists(), f"missing {drop_migration}")
        sql = drop_migration.read_text(encoding="utf-8")
        self.assertIn("DROP COLUMN IF EXISTS lease_expires_at", sql)
        self.assertIn("DROP COLUMN IF EXISTS lease_owner", sql)

    def test_chunks_hash_partitioning_preserves_force_rls_and_hnsw_params(self) -> None:
        part_migration = ASK_MIGRATIONS_DIR / "20261220000016_partition_chunks_hash_tenant_hnsw.sql"
        self.assertTrue(part_migration.exists(), f"missing {part_migration}")
        sql = part_migration.read_text(encoding="utf-8")
        self.assertIn("SET LOCAL lock_timeout = '2s'", sql)
        self.assertIn("PARTITION BY HASH (tenant_id)", sql)
        self.assertIn("MODULUS 16", sql)
        self.assertIn("FORCE ROW LEVEL SECURITY", sql)
        self.assertIn("tenant_isolation_chunks", sql)
        self.assertIn("WITH (m = 16, ef_construction = 128)", sql)

    def test_compliant_zero_downtime_migration_passes(self) -> None:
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
        findings = linter.lint_migration_text("20261220000016_safe.sql", sql)
        self.assertEqual(findings, [])

    def test_detects_missing_lock_timeout_non_concurrent_index_and_unpaginated_update(self) -> None:
        sql = """
        ALTER TABLE ask_proof_anchors
            ADD COLUMN IF NOT EXISTS bad_col TEXT NOT NULL;

        UPDATE ask_proof_anchors
        SET bad_col = 'x'
        WHERE bad_col IS NULL;

        CREATE UNIQUE INDEX IF NOT EXISTS ask_proof_anchors_bad_idx
            ON ask_proof_anchors (bad_col);
        """
        findings = linter.lint_migration_text("20261220000017_unsafe.sql", sql)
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

    def test_pragma_opt_out_allows_explicitly_justified_rule(self) -> None:
        sql = """
        -- zero-downtime-allow: NON_CONCURRENT_INDEX (tabela recém-criada vazia)
        SET lock_timeout = '3s';
        CREATE TABLE IF NOT EXISTS fresh_table (id BIGINT PRIMARY KEY);
        CREATE INDEX IF NOT EXISTS fresh_table_idx ON fresh_table (id);
        """
        findings = linter.lint_migration_text("20261220000018_opt_out.sql", sql)
        self.assertEqual(findings, [])

    def test_full_audit_without_baseline_reports_exact_legacy_arkhe_ask_debt(self) -> None:
        findings = linter.lint_migrations_dir(ASK_MIGRATIONS_DIR, use_baseline=False)
        missing_lt_files = {f.file for f in findings if f.rule == "MISSING_LOCK_TIMEOUT"}
        non_conc_files = {f.file for f in findings if f.rule == "NON_CONCURRENT_INDEX"}
        unpaginated_files = {f.file for f in findings if f.rule == "UNPAGINATED_UPDATE"}

        self.assertEqual(len(missing_lt_files), 16)
        self.assertEqual(len(non_conc_files), 8)
        self.assertEqual(unpaginated_files, {"20261218000011_proof_anchor_leaf_count.sql"})

    def test_repo_historical_allowlist_is_exact_and_clean(self) -> None:
        self.assertEqual(
            linter.DEFAULT_MIGRATION_DIRS,
            (
                "apps/arkhe-ask/migrations",
                "storage/sql/migrations",
                "apps/arkhe-custody/migrations",
                "integration/arkhe-ritual/migrations",
                "packaging/core/deploy/cloud/migrations",
                "evidence/aaca-evidence-api/migrations",
            ),
        )
        self.assertEqual(len(linter.HISTORICAL_ARKHE_ASK_MIGRATIONS), 16)
        self.assertEqual(len(linter.HISTORICAL_CLOUD_MIGRATIONS), 12)
        self.assertEqual(
            linter.HISTORICAL_ARKHE_CUSTODY_MIGRATIONS,
            frozenset(
                {
                    "apps/arkhe-custody/migrations/20261201000001_custody_records.sql",
                    "apps/arkhe-custody/migrations/20261215000002_custody_records_rls.sql",
                }
            ),
        )
        self.assertEqual(
            linter.HISTORICAL_ARKHE_RITUAL_MIGRATIONS,
            frozenset(
                {
                    "integration/arkhe-ritual/migrations/20261201000001_ritual.sql",
                    "integration/arkhe-ritual/migrations/20261201000002_stripe_test.sql",
                    "integration/arkhe-ritual/migrations/20261219000003_tenant_mmr_state.sql",
                }
            ),
        )
        self.assertNotIn(
            "apps/arkhe-custody/migrations/20261221000003_custody_unanchored_partial_index.sql",
            linter.HISTORICAL_MIGRATIONS_ALLOWLIST,
        )
        self.assertFalse(
            any(
                rel_path.startswith("evidence/aaca-evidence-api/migrations/")
                for rel_path in linter.HISTORICAL_MIGRATIONS_ALLOWLIST
            ),
            "Migrações de evidence/aaca-evidence-api/migrations não devem entrar na allowlist histórica",
        )
        for rel_path in linter.HISTORICAL_MIGRATIONS_ALLOWLIST:
            self.assertTrue(
                (ROOT / rel_path).is_file(),
                f"Entrada obsoleta na allowlist histórica: {rel_path}",
            )

        report = linter.run_lint(ROOT)
        self.assertEqual(report.status, "ok")
        self.assertEqual(report.violations, [])
        self.assertIn(
            "apps/arkhe-custody/migrations/20261221000003_custody_unanchored_partial_index.sql",
            report.checked_files,
        )
        self.assertIn(
            "evidence/aaca-evidence-api/migrations/20261225000001_aaca_evidences_rls.sql",
            report.checked_files,
        )
        self.assertTrue(
            any(
                rel_path.startswith("evidence/aaca-evidence-api/migrations/")
                for rel_path in report.checked_files
            ),
            "Migrações de evidence/aaca-evidence-api/migrations devem ser auditadas por padrão",
        )
        self.assertEqual(set(report.allowlisted_files), set(linter.HISTORICAL_MIGRATIONS_ALLOWLIST))
        payload = report.to_dict()
        self.assertEqual(payload["schema_version"], linter.SCHEMA_VERSION)
        # Garante serialização JSON limpa.
        json.dumps(payload)

    def test_default_dirs_reject_blocking_migrations_in_custody_and_ritual(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            repo = Path(tmpdir)
            for rel_dir in ("apps/arkhe-custody/migrations", "integration/arkhe-ritual/migrations"):
                mig_dir = repo / rel_dir
                mig_dir.mkdir(parents=True)
                (mig_dir / "20261222000099_blocking.sql").write_text(
                    "CREATE INDEX idx_blocking ON example_tbl (id);\n",
                    encoding="utf-8",
                )

            report = linter.run_lint(repo)
            self.assertEqual(report.status, "failed")
            violating_files = {v.file for v in report.violations}
            self.assertIn(
                "apps/arkhe-custody/migrations/20261222000099_blocking.sql", violating_files
            )
            self.assertIn(
                "integration/arkhe-ritual/migrations/20261222000099_blocking.sql", violating_files
            )
            rules = {v.rule for v in report.violations}
            self.assertIn(linter.RULE_MISSING_LOCK_TIMEOUT, rules)
            self.assertIn(linter.RULE_NON_CONCURRENT_INDEX, rules)

    def test_default_dirs_reject_blocking_migrations_in_cloud_billing(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            repo = Path(tmpdir)
            mig_dir = repo / "packaging/core/deploy/cloud/migrations"
            mig_dir.mkdir(parents=True)
            (mig_dir / "20261222000099_blocking_cloud_billing.sql").write_text(
                "CREATE INDEX idx_blocking_cloud_billing ON billing_accounts (tenant_id);\n",
                encoding="utf-8",
            )

            report = linter.run_lint(repo)
            self.assertEqual(report.status, "failed")
            violating_files = {v.file for v in report.violations}
            self.assertIn(
                "packaging/core/deploy/cloud/migrations/20261222000099_blocking_cloud_billing.sql",
                violating_files,
            )
            rules = {v.rule for v in report.violations}
            self.assertIn(linter.RULE_MISSING_LOCK_TIMEOUT, rules)
            self.assertIn(linter.RULE_NON_CONCURRENT_INDEX, rules)

    def test_default_dirs_reject_blocking_migrations_in_aaca_evidence_api(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            repo = Path(tmpdir)
            mig_dir = repo / "evidence/aaca-evidence-api/migrations"
            mig_dir.mkdir(parents=True)
            blocking_rel = "evidence/aaca-evidence-api/migrations/20261225000099_blocking_aaca.sql"
            (repo / blocking_rel).write_text(
                "CREATE INDEX idx_blocking_aaca_evidences ON aaca_evidences (tenant_id);\n",
                encoding="utf-8",
            )

            report = linter.run_lint(repo)
            self.assertEqual(report.status, "failed")
            aaca_violations = [v for v in report.violations if v.file == blocking_rel]
            self.assertTrue(
                aaca_violations,
                f"Execução padrão deve rejeitar migração bloqueante em {blocking_rel}",
            )
            aaca_rules = {v.rule for v in aaca_violations}
            self.assertIn(linter.RULE_MISSING_LOCK_TIMEOUT, aaca_rules)
            self.assertIn(linter.RULE_NON_CONCURRENT_INDEX, aaca_rules)

    def test_default_cli_passes_with_frozen_baseline_and_fails_closed_on_new_violation(
        self,
    ) -> None:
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

    def test_ci_workflow_enables_check_rust_uuid_v4(self) -> None:
        wf = MULTICLOUD_WORKFLOW.read_text(encoding="utf-8")
        self.assertRegex(
            wf,
            r"python3?\s+scripts/check_sql_migrations_zero_downtime\.py\b[^\n]*--check-rust-uuid-v4",
            "multicloud-validate.yml deve invocar scripts/check_sql_migrations_zero_downtime.py com --check-rust-uuid-v4",
        )

    def _extract_multicloud_pr_paths(self, wf: str) -> list[str]:
        # Extrai explicitamente as entradas sob on.pull_request.paths preservando duplicatas sem depender de PyYAML.
        pr_paths: list[str] = []
        in_on = False
        in_pull_request = False
        in_paths = False
        paths_indent = -1
        for raw_line in wf.splitlines():
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            indent = len(raw_line) - len(raw_line.lstrip(" "))
            if indent == 0:
                in_on = stripped == "on:"
                in_pull_request = False
                in_paths = False
                continue
            if not in_on:
                continue
            if indent == 2:
                in_pull_request = stripped == "pull_request:"
                in_paths = False
                continue
            if not in_pull_request:
                continue
            if indent == 4 and stripped == "paths:":
                in_paths = True
                paths_indent = indent
                continue
            if in_paths:
                if indent <= paths_indent:
                    in_paths = False
                    continue
                if stripped.startswith("- "):
                    item = stripped[2:].strip().strip("'\"")
                    pr_paths.append(item)
        return pr_paths

    def test_ci_workflow_enforces_zero_downtime_linter(self) -> None:
        wf = MULTICLOUD_WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("scripts/check_sql_migrations_zero_downtime.py --check-rust-uuid-v4", wf)
        self.assertIn("scripts/tests/test_sql_migrations_zero_downtime.py", wf)
        self.assertIn("ops/multicloud/evidence/requirements.txt", wf)
        evidence_reqs = (ROOT / "ops/multicloud/evidence/requirements.txt").read_text(
            encoding="utf-8"
        )
        pglast_match = re.search(r"(?m)^pglast==(?P<major>\d+)\.(?P<minor>\d+)", evidence_reqs)
        if pglast_match is None:
            self.fail(
                "ops/multicloud/evidence/requirements.txt deve fixar pglast>=7.0 para o job local-contracts"
            )
        self.assertGreaterEqual(int(pglast_match.group("major")), 7)

        pr_paths = set(self._extract_multicloud_pr_paths(wf))

        self.assertIn(
            "evidence/aaca-evidence-api/migrations/**",
            pr_paths,
            "multicloud-validate.yml deve incluir 'evidence/aaca-evidence-api/migrations/**' em on.pull_request.paths",
        )
        for mig_dir in linter.DEFAULT_MIGRATION_DIRS:
            self.assertIn(
                f"{mig_dir}/**",
                pr_paths,
                f"multicloud-validate.yml on.pull_request.paths omite '{mig_dir}/**'",
            )
        for rust_dir in linter.DEFAULT_RUST_PERSISTENCE_DIRS:
            covered = any(
                p == f"{rust_dir}/**" or (p.endswith("/**") and rust_dir.startswith(p[:-2]))
                for p in pr_paths
            )
            self.assertTrue(
                covered,
                f"multicloud-validate.yml on.pull_request.paths omite cobertura para '{rust_dir}'",
            )

    def test_ci_workflow_rust_persistence_dirs_parity_without_duplicates(self) -> None:
        wf = MULTICLOUD_WORKFLOW.read_text(encoding="utf-8")
        pr_paths_list = self._extract_multicloud_pr_paths(wf)
        self.assertTrue(
            pr_paths_list,
            "multicloud-validate.yml deve declarar entradas em on.pull_request.paths",
        )

        seen_paths: set[str] = set()
        duplicate_paths: list[str] = []
        for entry in pr_paths_list:
            if entry in seen_paths:
                duplicate_paths.append(entry)
            seen_paths.add(entry)
        self.assertEqual(
            duplicate_paths,
            [],
            f"multicloud-validate.yml on.pull_request.paths contém entradas duplicadas: {duplicate_paths}",
        )

        self.assertEqual(
            len(linter.DEFAULT_RUST_PERSISTENCE_DIRS),
            len(set(linter.DEFAULT_RUST_PERSISTENCE_DIRS)),
            "DEFAULT_RUST_PERSISTENCE_DIRS não deve conter diretórios duplicados",
        )

        for rust_dir in linter.DEFAULT_RUST_PERSISTENCE_DIRS:
            self.assertTrue(
                (ROOT / rust_dir).is_dir(),
                f"Diretório de persistência Rust '{rust_dir}' não existe no repositório",
            )
            covered = any(
                p == f"{rust_dir}/**" or (p.endswith("/**") and rust_dir.startswith(p[:-2]))
                for p in pr_paths_list
            )
            self.assertTrue(
                covered,
                f"multicloud-validate.yml on.pull_request.paths não cobre '{rust_dir}' de DEFAULT_RUST_PERSISTENCE_DIRS",
            )

    def test_rejects_duplicate_index_definition(self) -> None:
        # 1. Duplicação dentro de uma única migração falha fechado.
        inline_dup_sql = """
SET lock_timeout = '5s';
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_calibration_pairs_tenant_cohort_seq
    ON public.calibration_pairs (tenant_id, cohort_digest, pair_sequence ASC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_calibration_pairs_tenant_cohort_seq
    ON public.calibration_pairs (tenant_id, cohort_digest, pair_sequence ASC);
"""
        inline_findings = linter.lint_migration_text(
            "20261221000099_dup_inline.sql", inline_dup_sql
        )
        self.assertEqual(
            [f.rule for f in inline_findings],
            [linter.RULE_DUPLICATE_INDEX_DEFINITION],
        )

        # 2. Duplicação entre migrações consecutivas (padrão idx_calibration_pairs_tenant_cohort_seq) falha fechado,
        #    enquanto recriação após DROP INDEX CONCURRENTLY intermediário é permitida.
        with tempfile.TemporaryDirectory() as tmpdir:
            repo = Path(tmpdir)
            mig_dir = repo / "storage/sql/migrations"
            mig_dir.mkdir(parents=True)
            (mig_dir / "20261213000029_calibration_pairs_sequence.sql").write_text(
                (
                    "SET lock_timeout = '5s';\n"
                    "CREATE INDEX CONCURRENTLY idx_calibration_pairs_tenant_cohort_seq "
                    "ON public.calibration_pairs (tenant_id, cohort_digest, pair_sequence ASC);\n"
                ),
                encoding="utf-8",
            )
            (mig_dir / "20261221000036_duplicate_calibration_idx.sql").write_text(
                (
                    "SET lock_timeout = '5s';\n"
                    "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_calibration_pairs_tenant_cohort_seq "
                    "ON public.calibration_pairs (tenant_id, cohort_digest, pair_sequence ASC);\n"
                ),
                encoding="utf-8",
            )

            report = linter.run_lint(
                repo, migration_dirs=("storage/sql/migrations",), allowlist=frozenset()
            )
            self.assertEqual(report.status, "failed")
            dup_violations = [
                v for v in report.violations if v.rule == linter.RULE_DUPLICATE_INDEX_DEFINITION
            ]
            self.assertEqual(len(dup_violations), 1)
            self.assertIn("idx_calibration_pairs_tenant_cohort_seq", dup_violations[0].message)
            self.assertEqual(
                dup_violations[0].file,
                "storage/sql/migrations/20261221000036_duplicate_calibration_idx.sql",
            )

            # Inserir DROP INDEX CONCURRENTLY intermediário limpa o conflito.
            (mig_dir / "20261221000035_drop_calibration_idx.sql").write_text(
                (
                    "SET lock_timeout = '5s';\n"
                    "DROP INDEX CONCURRENTLY IF EXISTS idx_calibration_pairs_tenant_cohort_seq;\n"
                ),
                encoding="utf-8",
            )
            clean_report = linter.run_lint(
                repo, migration_dirs=("storage/sql/migrations",), allowlist=frozenset()
            )
            self.assertEqual(clean_report.status, "ok", clean_report.violations)

        # 3. Confirma que o linter sem baseline detecta o débito histórico real em
        #    storage/sql/migrations/20261213000030_incremental_calibration_accumulator.sql.
        storage_findings = linter.lint_migrations_dir(
            ROOT / "storage/sql/migrations", use_baseline=False
        )
        dup_storage = [
            f for f in storage_findings if f.rule == linter.RULE_DUPLICATE_INDEX_DEFINITION
        ]
        self.assertTrue(
            any(
                f.file == "20261213000030_incremental_calibration_accumulator.sql"
                and "idx_calibration_pairs_tenant_cohort_seq" in f.message
                for f in dup_storage
            ),
            f"expected historical duplicate idx_calibration_pairs_tenant_cohort_seq in {dup_storage}",
        )

    def test_fails_closed_on_missing_dir_blocking_ddl_and_unknown_pragma(self) -> None:
        # 1. Enum normativo fechado e alias legado explícito.
        expected_rules = frozenset(
            {
                linter.RULE_MISSING_LOCK_TIMEOUT,
                linter.RULE_NON_CONCURRENT_INDEX,
                linter.RULE_NON_CONCURRENT_DROP_INDEX,
                linter.RULE_BLOCKING_ADD_CONSTRAINT,
                linter.RULE_UNSAFE_ADD_NOT_NULL,
                linter.RULE_BLOCKING_SET_NOT_NULL,
                linter.RULE_BLOCKING_ALTER_COLUMN_TYPE,
                linter.RULE_UNSAFE_DROP_COLUMN,
                linter.RULE_UNPAGINATED_UPDATE,
                linter.RULE_DUPLICATE_INDEX_DEFINITION,
                linter.RULE_UNKNOWN_ALLOW_PRAGMA,
                linter.RULE_MISSING_MIGRATIONS_DIR,
                linter.RULE_FINANCIAL_FLOAT_TYPE,
                linter.RULE_MV_MISSING_UNIQUE_INDEX,
                linter.RULE_UUID_V4_DEFAULT,
                linter.RULE_REPEATING_COLUMN_GROUP,
                linter.RULE_POLYMORPHIC_ASSOCIATION_FORBIDDEN,
                linter.RULE_UNCONSTRAINED_POLYMORPHIC_REF,
                linter.RULE_TIMESTAMP_WITHOUT_TZ,
                linter.RULE_FK_MISSING_ON_DELETE,
            }
        )
        self.assertEqual(linter.KNOWN_RULES, expected_rules)
        self.assertEqual(linter.RULE_ENUM, expected_rules)
        self.assertEqual(
            linter.LEGACY_RULE_ALIASES,
            {"BLOCKING_CREATE_INDEX": linter.RULE_NON_CONCURRENT_INDEX},
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            repo = Path(tmpdir)
            missing_dir = repo / "dir_inexistente_teste_z9"

            # 2. Diretório ausente deve falhar fechado tanto via API run_lint quanto via CLI subprocess.
            missing_report = linter.run_lint(
                repo, migration_dirs=(str(missing_dir),), allowlist=frozenset()
            )
            self.assertEqual(missing_report.status, "failed")
            self.assertEqual(
                [v.rule for v in missing_report.violations],
                [linter.RULE_MISSING_MIGRATIONS_DIR],
            )

            missing_cli = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts/check_sql_migrations_zero_downtime.py"),
                    "--migrations-dir",
                    str(missing_dir),
                    "--format",
                    "json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(missing_cli.returncode, 1)
            missing_payload = json.loads(missing_cli.stdout)
            self.assertEqual(missing_payload["status"], "failed")
            self.assertEqual(
                [v["rule"] for v in missing_payload["violations"]],
                [linter.RULE_MISSING_MIGRATIONS_DIR],
            )

            # 3. DDL ACCESS EXCLUSIVE (DROP INDEX sem CONCURRENTLY, SET NOT NULL, ALTER COLUMN TYPE)
            #    e pragma desconhecido (-- zero-downtime-allow: FAKE_RULE) devem falhar fechado.
            mig_dir = repo / "migrations"
            mig_dir.mkdir(parents=True)
            unsafe_file = mig_dir / "20261223000001_adversarial_blocking_ddl.sql"
            unsafe_file.write_text(
                (
                    "-- zero-downtime-allow: FAKE_RULE\n"
                    "SET lock_timeout = '2s';\n"
                    "DROP INDEX IF EXISTS idx_legacy_blocking;\n"
                    "ALTER TABLE chunks ALTER COLUMN tenant_id SET NOT NULL;\n"
                    "ALTER TABLE chunks ALTER payload SET DATA TYPE TEXT;\n"
                    "ALTER TABLE chunks ALTER COLUMN audit_epoch TYPE BIGINT;\n"
                ),
                encoding="utf-8",
            )

            ddl_report = linter.run_lint(
                repo, migration_dirs=("migrations",), allowlist=frozenset()
            )
            self.assertEqual(ddl_report.status, "failed")
            ddl_rules = {v.rule for v in ddl_report.violations}
            self.assertEqual(
                ddl_rules,
                {
                    linter.RULE_UNKNOWN_ALLOW_PRAGMA,
                    linter.RULE_NON_CONCURRENT_DROP_INDEX,
                    linter.RULE_BLOCKING_SET_NOT_NULL,
                    linter.RULE_BLOCKING_ALTER_COLUMN_TYPE,
                },
            )

            # Execução via CLI subprocess + verificação de determinismo JSON (sort_keys + NFC).
            cli_run_1 = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts/check_sql_migrations_zero_downtime.py"),
                    "--repo-root",
                    str(repo),
                    "--migrations-dir",
                    "migrations",
                    "--format",
                    "json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            cli_run_2 = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts/check_sql_migrations_zero_downtime.py"),
                    "--repo-root",
                    str(repo),
                    "--migrations-dir",
                    "migrations",
                    "--format",
                    "json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(cli_run_1.returncode, 1)
            self.assertEqual(cli_run_1.stdout, cli_run_2.stdout)
            self.assertEqual(
                cli_run_1.stdout,
                unicodedata.normalize("NFC", cli_run_1.stdout),
            )
            parsed = json.loads(cli_run_1.stdout)
            self.assertEqual(
                cli_run_1.stdout.strip(),
                json.dumps(parsed, indent=2, sort_keys=True, ensure_ascii=False),
            )
            self.assertEqual(
                {v["rule"] for v in parsed["violations"]},
                {
                    linter.RULE_UNKNOWN_ALLOW_PRAGMA,
                    linter.RULE_NON_CONCURRENT_DROP_INDEX,
                    linter.RULE_BLOCKING_SET_NOT_NULL,
                    linter.RULE_BLOCKING_ALTER_COLUMN_TYPE,
                },
            )

        # 4. Alias legado BLOCKING_CREATE_INDEX continua aceito e mapeado; DROP INDEX CONCURRENTLY
        #    e literal em RAISE NOTICE dentro de DO $$ passam; canonical_json normaliza NFD -> NFC e ordena chaves.
        legacy_alias_sql = (
            "-- zero-downtime-allow: BLOCKING_CREATE_INDEX (tabela vazia)\n"
            "SET lock_timeout = '2s';\n"
            "CREATE INDEX idx_empty_tbl ON empty_tbl (id);\n"
            "DROP INDEX CONCURRENTLY IF EXISTS idx_old_safe;\n"
            "DO $$\n"
            "BEGIN\n"
            "    RAISE NOTICE 'DROP INDEX IF EXISTS idx_inside_do';\n"
            "END $$;\n"
        )
        self.assertEqual(
            linter.lint_migration_text("20261223000002_safe_alias.sql", legacy_alias_sql),
            [],
        )

        nfd_name = unicodedata.normalize("NFD", "migração_ação")
        canonical = linter.canonical_json({"z": nfd_name, "a": 1})
        self.assertEqual(canonical, unicodedata.normalize("NFC", canonical))
        self.assertLess(canonical.index('"a"'), canonical.index('"z"'))

        # 5. As 11 migrações ativas do repositório continuam passando com exit code 0.
        repo_cli = subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts/check_sql_migrations_zero_downtime.py"),
                "--format",
                "json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(repo_cli.returncode, 0, repo_cli.stderr or repo_cli.stdout)
        repo_payload = json.loads(repo_cli.stdout)
        self.assertEqual(repo_payload["status"], "ok")
        self.assertEqual(repo_payload["violations"], [])
        self.assertGreaterEqual(len(repo_payload["checked_files"]), 11)

    def test_broker_ap2_risk_ledger_partial_indexes_and_rls_lock_contract(self) -> None:
        storage_dir = ROOT / "storage" / "sql" / "migrations"
        window_rel = "storage/sql/migrations/20261227000037_broker_ap2_risk_ledger_window_idx.sql"
        reserved_rel = (
            "storage/sql/migrations/20261227000038_broker_ap2_risk_ledger_reserved_op_idx.sql"
        )
        window_path = ROOT / window_rel
        reserved_path = ROOT / reserved_rel

        self.assertTrue(window_path.is_file(), f"migração ausente: {window_rel}")
        self.assertTrue(reserved_path.is_file(), f"migração ausente: {reserved_rel}")
        self.assertNotIn(window_rel, linter.HISTORICAL_MIGRATIONS_ALLOWLIST)
        self.assertNotIn(reserved_rel, linter.HISTORICAL_MIGRATIONS_ALLOWLIST)

        window_sql = window_path.read_text(encoding="utf-8")
        reserved_sql = reserved_path.read_text(encoding="utf-8")

        for rel_path, sql in ((window_rel, window_sql), (reserved_rel, reserved_sql)):
            lines = sql.splitlines()
            self.assertTrue(lines, f"{rel_path} está vazio")
            self.assertEqual(
                lines[0].strip().lower(),
                "-- no-transaction",
                f"{rel_path} usa CONCURRENTLY e deve iniciar com '-- no-transaction'",
            )
            self.assertIn(
                "-- zero-downtime-allow: MISSING_LOCK_TIMEOUT",
                sql,
                f"{rel_path} deve justificar MISSING_LOCK_TIMEOUT para migração -- no-transaction",
            )
            self.assertIn(
                "CREATE INDEX CONCURRENTLY IF NOT EXISTS",
                sql,
                f"{rel_path} deve criar índice com CREATE INDEX CONCURRENTLY IF NOT EXISTS",
            )
            self.assertEqual(
                linter.lint_sql_content(rel_path, sql),
                [],
                f"{rel_path} não pode violar o linter zero-downtime",
            )

        self.assertRegex(
            window_sql,
            re.compile(
                r"CREATE\s+INDEX\s+CONCURRENTLY\s+IF\s+NOT\s+EXISTS\s+"
                r"idx_broker_ap2_risk_ledger_window_exposure\s+"
                r"ON\s+broker_ap2_risk_ledger\s*"
                r"\(\s*tenant_id\s*,\s*channel_id\s*,\s*currency\s*,\s*window_start_unix\s*,\s*window_seconds\s*\)\s+"
                r"INCLUDE\s*\(\s*status\s*,\s*amount_minor\s*\)\s+"
                r"WHERE\s+status\s+IN\s*\(\s*'RESERVED'\s*,\s*'SETTLED'\s*\)",
                re.IGNORECASE | re.DOTALL,
            ),
            f"{window_rel} deve definir o índice covering parcial da janela de exposição",
        )
        self.assertRegex(
            reserved_sql,
            re.compile(
                r"CREATE\s+INDEX\s+CONCURRENTLY\s+IF\s+NOT\s+EXISTS\s+"
                r"idx_broker_ap2_risk_ledger_reserved_op\s+"
                r"ON\s+broker_ap2_risk_ledger\s*"
                r"\(\s*tenant_id\s*,\s*operation_id\s*\)\s+"
                r"WHERE\s+status\s*=\s*'RESERVED'",
                re.IGNORECASE | re.DOTALL,
            ),
            f"{reserved_rel} deve definir o índice parcial de reconciliação por operation_id",
        )

        lock_path = ROOT / "config" / "migrations.lock.json"
        lock_data = json.loads(lock_path.read_text(encoding="utf-8"))
        storage_suite = lock_data["suites"]["storage-sql"]
        self.assertIn(
            "broker_ap2_risk_ledger",
            storage_suite["rls_tables"],
            "config/migrations.lock.json deve registrar 'broker_ap2_risk_ledger' em suites.storage-sql.rls_tables",
        )
        for path in (window_path, reserved_path):
            expected_sha = hashlib.sha256(path.read_bytes()).hexdigest()
            self.assertEqual(
                storage_suite["migrations"].get(path.name),
                expected_sha,
                f"SHA-256 de {path.name} ausente ou divergente em config/migrations.lock.json",
            )
            self.assertEqual(path.parent, storage_dir)

    def test_broker_ap2_risk_drawdown_state_rls_and_lock_contract(self) -> None:
        storage_dir = ROOT / "storage" / "sql" / "migrations"
        drawdown_rel = "storage/sql/migrations/20261227000039_broker_ap2_risk_drawdown_state.sql"
        drawdown_path = ROOT / drawdown_rel

        self.assertTrue(drawdown_path.is_file(), f"migração ausente: {drawdown_rel}")
        self.assertNotIn(drawdown_rel, linter.HISTORICAL_MIGRATIONS_ALLOWLIST)
        self.assertEqual(drawdown_path.parent, storage_dir)

        drawdown_sql = drawdown_path.read_text(encoding="utf-8")
        self.assertEqual(
            linter.lint_sql_content(drawdown_rel, drawdown_sql),
            [],
            f"{drawdown_rel} não pode violar o linter zero-downtime",
        )
        for table in ("broker_ap2_risk_channel_state", "broker_ap2_risk_drawdown_resets"):
            self.assertIn(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;", drawdown_sql)
            self.assertIn(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY;", drawdown_sql)

        lock_path = ROOT / "config" / "migrations.lock.json"
        lock_data = json.loads(lock_path.read_text(encoding="utf-8"))
        storage_suite = lock_data["suites"]["storage-sql"]
        for table in ("broker_ap2_risk_channel_state", "broker_ap2_risk_drawdown_resets"):
            self.assertIn(
                table,
                storage_suite["rls_tables"],
                f"config/migrations.lock.json deve registrar '{table}' em suites.storage-sql.rls_tables",
            )

        expected_sha = hashlib.sha256(drawdown_path.read_bytes()).hexdigest()
        self.assertEqual(
            storage_suite["migrations"].get(drawdown_path.name),
            expected_sha,
            f"SHA-256 de {drawdown_path.name} ausente ou divergente em config/migrations.lock.json",
        )

    def test_broker_ap2_risk_drawdown_resets_composite_index_and_rls_lock_contract(self) -> None:
        storage_dir = ROOT / "storage" / "sql" / "migrations"
        state_rel = "storage/sql/migrations/20261227000039_broker_ap2_risk_drawdown_state.sql"
        idx_rel = "storage/sql/migrations/20261227000040_broker_ap2_risk_drawdown_resets_idx.sql"
        state_path = ROOT / state_rel
        idx_path = ROOT / idx_rel

        self.assertTrue(state_path.is_file(), f"migração ausente: {state_rel}")
        self.assertTrue(idx_path.is_file(), f"migração ausente: {idx_rel}")
        self.assertNotIn(idx_rel, linter.HISTORICAL_MIGRATIONS_ALLOWLIST)

        idx_sql = idx_path.read_text(encoding="utf-8")
        lines = idx_sql.splitlines()
        self.assertTrue(lines, f"{idx_rel} está vazio")
        self.assertEqual(
            lines[0].strip().lower(),
            "-- no-transaction",
            f"{idx_rel} usa CONCURRENTLY e deve iniciar com '-- no-transaction'",
        )
        self.assertIn(
            "-- zero-downtime-allow: MISSING_LOCK_TIMEOUT",
            idx_sql,
            f"{idx_rel} deve justificar MISSING_LOCK_TIMEOUT para migração -- no-transaction",
        )
        self.assertIn(
            "CREATE INDEX CONCURRENTLY IF NOT EXISTS",
            idx_sql,
            f"{idx_rel} deve criar índice com CREATE INDEX CONCURRENTLY IF NOT EXISTS",
        )
        self.assertEqual(
            linter.lint_sql_content(idx_rel, idx_sql),
            [],
            f"{idx_rel} não pode violar o linter zero-downtime",
        )
        self.assertRegex(
            idx_sql,
            re.compile(
                r"CREATE\s+INDEX\s+CONCURRENTLY\s+IF\s+NOT\s+EXISTS\s+"
                r"idx_broker_ap2_risk_drawdown_resets_channel_id\s+"
                r"ON\s+broker_ap2_risk_drawdown_resets\s*"
                r"\(\s*tenant_id\s*,\s*channel_id\s*,\s*currency\s*,\s*id\s*\)",
                re.IGNORECASE | re.DOTALL,
            ),
            f"{idx_rel} deve definir o índice B-Tree composto (tenant_id, channel_id, currency, id) em broker_ap2_risk_drawdown_resets",
        )

        lock_path = ROOT / "config" / "migrations.lock.json"
        lock_data = json.loads(lock_path.read_text(encoding="utf-8"))
        storage_suite = lock_data["suites"]["storage-sql"]
        for rls_table in ("broker_ap2_risk_channel_state", "broker_ap2_risk_drawdown_resets"):
            self.assertIn(
                rls_table,
                storage_suite["rls_tables"],
                f"config/migrations.lock.json deve registrar '{rls_table}' em suites.storage-sql.rls_tables",
            )
        for path in (state_path, idx_path):
            expected_sha = hashlib.sha256(path.read_bytes()).hexdigest()
            self.assertEqual(
                storage_suite["migrations"].get(path.name),
                expected_sha,
                f"SHA-256 de {path.name} ausente ou divergente em config/migrations.lock.json",
            )
            self.assertEqual(path.parent, storage_dir)

    def test_broker_ap2_risk_drawdown_resets_covering_index_and_rls_lock_contract(self) -> None:
        storage_dir = ROOT / "storage" / "sql" / "migrations"
        covering_idx_rel = (
            "storage/sql/migrations/20261227000041_broker_ap2_risk_drawdown_resets_covering_idx.sql"
        )
        drop_legacy_rel = "storage/sql/migrations/20261227000042_drop_broker_ap2_risk_drawdown_resets_non_covering_idx.sql"
        covering_idx_path = ROOT / covering_idx_rel
        drop_legacy_path = ROOT / drop_legacy_rel

        self.assertTrue(covering_idx_path.is_file(), f"migração ausente: {covering_idx_rel}")
        self.assertTrue(drop_legacy_path.is_file(), f"migração ausente: {drop_legacy_rel}")
        self.assertNotIn(covering_idx_rel, linter.HISTORICAL_MIGRATIONS_ALLOWLIST)
        self.assertNotIn(drop_legacy_rel, linter.HISTORICAL_MIGRATIONS_ALLOWLIST)

        covering_sql = covering_idx_path.read_text(encoding="utf-8")
        covering_lines = covering_sql.splitlines()
        self.assertTrue(covering_lines, f"{covering_idx_rel} está vazio")
        self.assertEqual(
            covering_lines[0].strip().lower(),
            "-- no-transaction",
            f"{covering_idx_rel} usa CONCURRENTLY e deve iniciar com '-- no-transaction'",
        )
        self.assertIn(
            "-- zero-downtime-allow: MISSING_LOCK_TIMEOUT",
            covering_sql,
            f"{covering_idx_rel} deve justificar MISSING_LOCK_TIMEOUT para migração -- no-transaction",
        )
        self.assertIn(
            "CREATE INDEX CONCURRENTLY IF NOT EXISTS",
            covering_sql,
            f"{covering_idx_rel} deve criar índice com CREATE INDEX CONCURRENTLY IF NOT EXISTS",
        )
        self.assertEqual(
            linter.lint_sql_content(covering_idx_rel, covering_sql),
            [],
            f"{covering_idx_rel} não pode violar o linter zero-downtime",
        )
        self.assertRegex(
            covering_sql,
            re.compile(
                r"CREATE\s+INDEX\s+CONCURRENTLY\s+IF\s+NOT\s+EXISTS\s+"
                r"idx_broker_ap2_risk_drawdown_resets_channel_covering\s+"
                r"ON\s+broker_ap2_risk_drawdown_resets\s*"
                r"\(\s*tenant_id\s*,\s*channel_id\s*,\s*currency\s*,\s*id\s*\)\s+"
                r"INCLUDE\s*\(\s*operator_id\s*,\s*reason\s*,\s*reset_at_unix\s*,\s*previous_drawdown_minor\s*\)",
                re.IGNORECASE | re.DOTALL,
            ),
            f"{covering_idx_rel} deve definir o índice B-Tree covering de drawdown_reset_audits",
        )

        drop_sql = drop_legacy_path.read_text(encoding="utf-8")
        drop_lines = drop_sql.splitlines()
        self.assertTrue(drop_lines, f"{drop_legacy_rel} está vazio")
        self.assertEqual(
            drop_lines[0].strip().lower(),
            "-- no-transaction",
            f"{drop_legacy_rel} usa CONCURRENTLY e deve iniciar com '-- no-transaction'",
        )
        self.assertIn(
            "-- zero-downtime-allow: MISSING_LOCK_TIMEOUT",
            drop_sql,
            f"{drop_legacy_rel} deve justificar MISSING_LOCK_TIMEOUT para migração -- no-transaction",
        )
        self.assertEqual(
            linter.lint_sql_content(drop_legacy_rel, drop_sql),
            [],
            f"{drop_legacy_rel} não pode violar o linter zero-downtime",
        )
        self.assertRegex(
            drop_sql,
            re.compile(
                r"DROP\s+INDEX\s+CONCURRENTLY\s+IF\s+EXISTS\s+"
                r"idx_broker_ap2_risk_drawdown_resets_channel_id\s*;",
                re.IGNORECASE | re.DOTALL,
            ),
            f"{drop_legacy_rel} deve remover o índice não-covering anterior com DROP INDEX CONCURRENTLY IF EXISTS",
        )

        lock_path = ROOT / "config" / "migrations.lock.json"
        lock_data = json.loads(lock_path.read_text(encoding="utf-8"))
        storage_suite = lock_data["suites"]["storage-sql"]
        for path in (covering_idx_path, drop_legacy_path):
            expected_sha = hashlib.sha256(path.read_bytes()).hexdigest()
            self.assertEqual(
                storage_suite["migrations"].get(path.name),
                expected_sha,
                f"SHA-256 de {path.name} ausente ou divergente em config/migrations.lock.json",
            )
            self.assertEqual(path.parent, storage_dir)

    def test_idempotency_keys_uuidv7_default_migration_and_lock_contract(self) -> None:
        storage_dir = ROOT / "storage" / "sql" / "migrations"
        mig_rel = "storage/sql/migrations/20261228000043_idempotency_keys_uuidv7_default.sql"
        mig_path = ROOT / mig_rel

        self.assertTrue(mig_path.is_file(), f"migração ausente: {mig_rel}")
        self.assertNotIn(mig_rel, linter.HISTORICAL_MIGRATIONS_ALLOWLIST)
        self.assertEqual(mig_path.parent, storage_dir)

        mig_sql = mig_path.read_text(encoding="utf-8")
        self.assertEqual(
            linter.lint_sql_content(mig_rel, mig_sql),
            [],
            f"{mig_rel} não pode violar o linter zero-downtime",
        )
        self.assertIn("SET lock_timeout = '5s';", mig_sql)
        self.assertIn("CREATE OR REPLACE FUNCTION public.arkhe_uuidv7()", mig_sql)
        self.assertIn("clock_timestamp()", mig_sql)
        self.assertIn("gen_random_bytes(10)", mig_sql)
        self.assertIn(
            "ALTER TABLE idempotency_keys ALTER COLUMN operation_id SET DEFAULT arkhe_uuidv7();",
            mig_sql,
        )

        lock_path = ROOT / "config" / "migrations.lock.json"
        lock_data = json.loads(lock_path.read_text(encoding="utf-8"))
        storage_suite = lock_data["suites"]["storage-sql"]
        expected_sha = hashlib.sha256(mig_path.read_bytes()).hexdigest()
        self.assertEqual(
            storage_suite["migrations"].get(mig_path.name),
            expected_sha,
            f"SHA-256 de {mig_path.name} ausente ou divergente em config/migrations.lock.json",
        )

    def test_security_invoker_projection_views_migration_and_lock_contract(self) -> None:
        storage_dir = ROOT / "storage" / "sql" / "migrations"
        mig_rel = "storage/sql/migrations/20261229000044_security_invoker_projection_views.sql"
        mig_path = ROOT / mig_rel

        self.assertTrue(mig_path.is_file(), f"migração ausente: {mig_rel}")
        self.assertNotIn(mig_rel, linter.HISTORICAL_MIGRATIONS_ALLOWLIST)
        self.assertEqual(mig_path.parent, storage_dir)

        mig_sql = mig_path.read_text(encoding="utf-8")
        self.assertEqual(
            linter.lint_sql_content(mig_rel, mig_sql),
            [],
            f"{mig_rel} não pode violar o linter zero-downtime",
        )
        self.assertIn("SET lock_timeout = '5s';", mig_sql)
        self.assertIn("DROP MATERIALIZED VIEW IF EXISTS tenant_usage_daily;", mig_sql)
        self.assertIn("DROP MATERIALIZED VIEW IF EXISTS verification_outcomes;", mig_sql)
        self.assertIn("CREATE VIEW tenant_usage_daily", mig_sql)
        self.assertIn("CREATE VIEW verification_outcomes", mig_sql)
        self.assertIn("WITH (security_invoker = true, security_barrier = true)", mig_sql)
        self.assertIn(
            "REVOKE ALL ON tenant_usage_daily, verification_outcomes FROM PUBLIC;", mig_sql
        )
        self.assertIn(
            "GRANT SELECT ON tenant_usage_daily, verification_outcomes TO arkhe_read;", mig_sql
        )

        lock_path = ROOT / "config" / "migrations.lock.json"
        lock_data = json.loads(lock_path.read_text(encoding="utf-8"))
        storage_suite = lock_data["suites"]["storage-sql"]
        expected_sha = hashlib.sha256(mig_path.read_bytes()).hexdigest()
        self.assertEqual(
            storage_suite["migrations"].get(mig_path.name),
            expected_sha,
            f"SHA-256 de {mig_path.name} ausente ou divergente em config/migrations.lock.json",
        )

    def test_aaca_evidences_pqc_algorithms_migration_and_lock_contract(self) -> None:
        mig_rel = "evidence/aaca-evidence-api/migrations/20270101000002_aaca_evidences_pqc_algorithms.sql"
        mig_path = ROOT / mig_rel

        self.assertTrue(mig_path.is_file(), f"migração ausente: {mig_rel}")
        self.assertNotIn(mig_rel, linter.HISTORICAL_MIGRATIONS_ALLOWLIST)

        mig_sql = mig_path.read_text(encoding="utf-8")
        self.assertEqual(
            linter.lint_sql_content(mig_rel, mig_sql),
            [],
            f"{mig_rel} não pode violar o linter zero-downtime",
        )
        self.assertIn("SET LOCAL lock_timeout = '5s';", mig_sql)
        self.assertIn("chk_aaca_evidences_signature_algorithm_pqc", mig_sql)
        self.assertIn("('ED25519', 'ML_DSA_65', 'HYBRID_ED25519_ML_DSA_65')", mig_sql)
        self.assertIn("NOT VALID;", mig_sql)
        self.assertIn("VALIDATE CONSTRAINT chk_aaca_evidences_signature_algorithm_pqc;", mig_sql)
        self.assertIn("DROP CONSTRAINT IF EXISTS aaca_evidences_signature_algorithm_check;", mig_sql)
        self.assertIn("ALTER TABLE aaca_evidences ENABLE ROW LEVEL SECURITY;", mig_sql)
        self.assertIn("ALTER TABLE aaca_evidences FORCE ROW LEVEL SECURITY;", mig_sql)

        lock_path = ROOT / "config" / "migrations.lock.json"
        lock_data = json.loads(lock_path.read_text(encoding="utf-8"))
        suite = lock_data["suites"]["aaca-evidence-api"]
        expected_sha = hashlib.sha256(mig_path.read_bytes()).hexdigest()
        self.assertEqual(
            suite["migrations"].get(mig_path.name),
            expected_sha,
            f"SHA-256 de {mig_path.name} ausente ou divergente em config/migrations.lock.json",
        )

    def test_ritual_destination_keys_pqc_migration_and_lock_contract(self) -> None:
        mig_rel = "integration/arkhe-ritual/migrations/20270101000005_ritual_destination_keys_pqc.sql"
        mig_path = ROOT / mig_rel

        self.assertTrue(mig_path.is_file(), f"migração ausente: {mig_rel}")
        self.assertNotIn(mig_rel, linter.HISTORICAL_MIGRATIONS_ALLOWLIST)

        mig_sql = mig_path.read_text(encoding="utf-8")
        self.assertEqual(
            linter.lint_sql_content(mig_rel, mig_sql),
            [],
            f"{mig_rel} não pode violar o linter zero-downtime",
        )
        self.assertIn("SET LOCAL lock_timeout = '5s';", mig_sql)
        self.assertIn("ADD COLUMN IF NOT EXISTS key_algorithm TEXT DEFAULT 'ED25519' NOT NULL;", mig_sql)
        self.assertIn(
            "('ED25519', 'ML_DSA_65', 'HYBRID_ED25519_ML_DSA_65', 'ML_KEM_1024')",
            mig_sql,
        )
        self.assertIn("octet_length(public_key) = 32", mig_sql)
        self.assertIn("octet_length(public_key) = 1952", mig_sql)
        self.assertIn("octet_length(public_key) = 1984", mig_sql)
        self.assertIn("octet_length(public_key) = 1568", mig_sql)
        self.assertIn("VALIDATE CONSTRAINT chk_ritual_destination_keys_algorithm;", mig_sql)
        self.assertIn("VALIDATE CONSTRAINT chk_ritual_destination_keys_public_key_len;", mig_sql)
        self.assertIn("DROP CONSTRAINT IF EXISTS ritual_destination_keys_public_key_check;", mig_sql)
        self.assertIn("ALTER TABLE ritual_destination_keys ENABLE ROW LEVEL SECURITY;", mig_sql)
        self.assertIn("ALTER TABLE ritual_destination_keys FORCE ROW LEVEL SECURITY;", mig_sql)

        lock_path = ROOT / "config" / "migrations.lock.json"
        lock_data = json.loads(lock_path.read_text(encoding="utf-8"))
        suite = lock_data["suites"]["arkhe-ritual"]
        expected_sha = hashlib.sha256(mig_path.read_bytes()).hexdigest()
        self.assertEqual(
            suite["migrations"].get(mig_path.name),
            expected_sha,
            f"SHA-256 de {mig_path.name} ausente ou divergente em config/migrations.lock.json",
        )


class TestZeroDowntimeMigrationsLinter(unittest.TestCase):
    """Testes de contrato para a regra fail-closed UNSAFE_DROP_COLUMN (expand-and-contract)."""

    def test_blocks_drop_column_without_expand_contract_guard(self) -> None:
        # 1. Caso mínimo via CLI e API: DROP COLUMN sem guarda contract falha fechado.
        probe_sql = "SET lock_timeout = '2s';\nALTER TABLE users DROP COLUMN email;\n"
        findings = linter.lint_migration_text("20261228000001_drop_email.sql", probe_sql)
        self.assertEqual([f.rule for f in findings], [linter.RULE_UNSAFE_DROP_COLUMN])
        self.assertIn("email", findings[0].message)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            (tmp_path / "20261228000001_drop_email.sql").write_text(probe_sql, encoding="utf-8")
            cli_res = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts/check_sql_migrations_zero_downtime.py"),
                    "--migrations-dir",
                    str(tmp_path),
                    "--format",
                    "json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(cli_res.returncode, 0)
            payload = json.loads(cli_res.stdout)
            self.assertEqual(payload["status"], "failed")
            self.assertEqual(
                [v["rule"] for v in payload["violations"]],
                [linter.RULE_UNSAFE_DROP_COLUMN],
            )

        # 2. Múltiplas cláusulas em um único ALTER TABLE + DROP COLUMN IF EXISTS + ONLY + DROP sem palavra COLUMN.
        multi_sql = """
        SET lock_timeout = '2s';
        ALTER TABLE users DROP COLUMN a, DROP COLUMN IF EXISTS b;
        ALTER TABLE public."users" DROP IF EXISTS legacy_flag CASCADE;
        ALTER TABLE ONLY public.users DROP COLUMN IF EXISTS "email" RESTRICT;
        """
        multi_findings = linter.lint_migration_text("20261228000002_drop_multi.sql", multi_sql)
        self.assertEqual(
            [f.rule for f in multi_findings],
            [
                linter.RULE_UNSAFE_DROP_COLUMN,
                linter.RULE_UNSAFE_DROP_COLUMN,
                linter.RULE_UNSAFE_DROP_COLUMN,
                linter.RULE_UNSAFE_DROP_COLUMN,
            ],
        )
        combined_msgs = " ".join(f.message for f in multi_findings)
        for col in ("a", "b", "legacy_flag", "email"):
            self.assertIn(col, combined_msgs)

        # 3. Pragma incompleto (sem justificativa ou sem evidência da fase contract/expand) permanece bloqueado.
        for incomplete_pragma in (
            "-- zero-downtime-allow: UNSAFE_DROP_COLUMN",
            "-- zero-downtime-allow: UNSAFE_DROP_COLUMN ()",
            "-- zero-downtime-allow: UNSAFE_DROP_COLUMN (limpeza rápida)",
            "-- zero-downtime-allow: UNSAFE_DROP_COLUMN (contract)",
        ):
            incomplete_sql = f"{incomplete_pragma}\nSET lock_timeout = '2s';\nALTER TABLE users DROP COLUMN email;\n"
            incomplete_findings = linter.lint_migration_text(
                "20261228000003_incomplete_pragma.sql", incomplete_sql
            )
            self.assertEqual(
                [f.rule for f in incomplete_findings],
                [linter.RULE_UNSAFE_DROP_COLUMN],
                f"pragma incompleto não deve liberar DROP COLUMN: {incomplete_pragma}",
            )

    def test_allows_drop_column_with_explicit_contract_pragma(self) -> None:
        # 1. Pragma completo com evidência explícita da fase contract/expand libera o DROP COLUMN.
        contract_sql = """
        -- zero-downtime-allow: UNSAFE_DROP_COLUMN (fase contract: expand concluída em 20261220000010_users_email_v2.sql; sem referências ativas no código)
        SET lock_timeout = '2s';
        ALTER TABLE users DROP COLUMN IF EXISTS email, DROP COLUMN legacy_email;
        """
        self.assertEqual(
            linter.lint_migration_text("20261228000004_contract_drop.sql", contract_sql),
            [],
        )

        # 2. Casos de borda que NÃO devem gerar falso positivo:
        #    DROP dentro de strings literais (simples e dollar-quoted), comentários,
        #    DROP CONSTRAINT, ALTER COLUMN ... DROP NOT NULL/DEFAULT/EXPRESSION/IDENTITY,
        #    e coluna chamada `drop` em ADD COLUMN.
        no_false_positive_sql = """
        -- ALTER TABLE users DROP COLUMN email;
        /* ALTER TABLE users DROP COLUMN other_col; */
        SET lock_timeout = '2s';
        ALTER TABLE users
            ADD COLUMN note TEXT DEFAULT 'DROP COLUMN email',
            ADD COLUMN note_box TEXT DEFAULT 'drop box',
            ADD COLUMN doc TEXT DEFAULT $$ALTER TABLE users DROP COLUMN email$$,
            ADD COLUMN drop TEXT,
            DROP CONSTRAINT IF EXISTS users_legacy_chk,
            ALTER COLUMN email DROP NOT NULL,
            ALTER COLUMN email DROP DEFAULT,
            ALTER COLUMN computed_col DROP EXPRESSION IF EXISTS,
            ALTER COLUMN id DROP IDENTITY IF EXISTS;
        """
        self.assertEqual(
            linter.lint_migration_text("20261228000005_no_fp.sql", no_false_positive_sql),
            [],
        )

    def test_rejects_float_in_financial_table_and_mv_without_unique_index(self) -> None:
        unsafe_sql = """
        SET lock_timeout = '5s';

        CREATE TABLE fact_billing_revenue_bad (
            event_id bigserial PRIMARY KEY,
            tenant_id text NOT NULL,
            amount_usd DOUBLE PRECISION NOT NULL
        );

        CREATE MATERIALIZED VIEW mv_tenant_mrr_without_pk AS
        SELECT tenant_id, COUNT(*)::bigint AS n
        FROM fact_billing_revenue_bad
        GROUP BY tenant_id;
        """
        findings = linter.lint_migration_text(
            "packaging/core/deploy/cloud/migrations/20261228000099_bad_analytics.sql",
            unsafe_sql,
        )
        rules = {f.rule for f in findings}
        self.assertIn(linter.RULE_FINANCIAL_FLOAT_TYPE, rules)
        self.assertIn(linter.RULE_MV_MISSING_UNIQUE_INDEX, rules)

    def test_rejects_uuid_v4_default_and_accepts_arkhe_uuidv7(self) -> None:
        unsafe_sql = """
        SET lock_timeout = '5s';

        CREATE TABLE sample_uuidv4_events (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid()
        );

        ALTER TABLE idempotency_keys
            ALTER COLUMN operation_id SET DEFAULT public.uuid_generate_v4();
        """
        findings = linter.lint_migration_text(
            "storage/sql/migrations/20261228000099_bad_uuid_default.sql",
            unsafe_sql,
        )
        self.assertEqual(
            [f.rule for f in findings],
            [linter.RULE_UUID_V4_DEFAULT, linter.RULE_UUID_V4_DEFAULT],
        )

        safe_sql = """
        -- DEFAULT gen_random_uuid() em comentário não deve disparar falso positivo
        SET lock_timeout = '5s';

        CREATE TABLE sample_uuidv7_events (
            id uuid PRIMARY KEY DEFAULT arkhe_uuidv7(),
            note text NOT NULL DEFAULT 'DEFAULT gen_random_uuid()'
        );

        ALTER TABLE idempotency_keys
            ALTER COLUMN operation_id SET DEFAULT arkhe_uuidv7();
        """
        self.assertEqual(
            linter.lint_migration_text(
                "storage/sql/migrations/20261228000100_good_uuid_default.sql",
                safe_sql,
            ),
            [],
        )

        pragma_sql = """
        -- zero-downtime-allow: UUID_V4_DEFAULT (identificador opaco intencionalmente não ordenável)
        SET lock_timeout = '5s';
        ALTER TABLE idempotency_keys
            ALTER COLUMN operation_id SET DEFAULT gen_random_uuid();
        """
        self.assertEqual(
            linter.lint_migration_text(
                "storage/sql/migrations/20261228000101_allowed_uuidv4.sql",
                pragma_sql,
            ),
            [],
        )

    def test_rejects_repeating_column_groups_and_accepts_normalized_schema(self) -> None:
        # Módulo 04 (1NF/BCNF): grupos de colunas repetitivas numeradas devem ser bloqueados.
        unsafe_underscore_sql = """
        SET lock_timeout = '5s';

        CREATE TABLE catalog_items_bad (
            id uuid PRIMARY KEY DEFAULT arkhe_uuidv7(),
            tag_1 text,
            tag_2 text,
            tag_3 text
        );
        """
        findings_underscore = linter.lint_migration_text(
            "storage/sql/migrations/20261228000102_bad_repeating_tags.sql",
            unsafe_underscore_sql,
        )
        self.assertEqual(
            [f.rule for f in findings_underscore],
            [linter.RULE_REPEATING_COLUMN_GROUP],
        )

        unsafe_compact_sql = """
        SET lock_timeout = '5s';

        CREATE TABLE customer_profiles_bad (
            id uuid PRIMARY KEY DEFAULT arkhe_uuidv7(),
            address1 text NOT NULL,
            address2 text
        );
        """
        findings_compact = linter.lint_migration_text(
            "storage/sql/migrations/20261228000103_bad_repeating_address.sql",
            unsafe_compact_sql,
        )
        self.assertEqual(
            [f.rule for f in findings_compact],
            [linter.RULE_REPEATING_COLUMN_GROUP],
        )

        # Positivo: tabela normalizada 1:N e coluna numerada isolada sem sequência 1/2.
        safe_normalized_sql = """
        -- tag_1, tag_2 em comentário não devem disparar falso positivo
        SET lock_timeout = '5s';

        CREATE TABLE catalog_items (
            id uuid PRIMARY KEY DEFAULT arkhe_uuidv7(),
            label text NOT NULL DEFAULT 'tag_1, tag_2',
            sha256 bytea NOT NULL
        );

        CREATE TABLE catalog_item_tags (
            item_id uuid NOT NULL REFERENCES catalog_items(id) ON DELETE CASCADE,
            tag text NOT NULL,
            PRIMARY KEY (item_id, tag)
        );
        """
        self.assertEqual(
            linter.lint_migration_text(
                "storage/sql/migrations/20261228000104_good_normalized_tags.sql",
                safe_normalized_sql,
            ),
            [],
        )

        # Pragma explícito libera exceção documentada.
        pragma_sql = """
        -- zero-downtime-allow: REPEATING_COLUMN_GROUP (compatibilidade transitória com layout externo legado)
        SET lock_timeout = '5s';

        CREATE TABLE legacy_addresses_import (
            id uuid PRIMARY KEY DEFAULT arkhe_uuidv7(),
            address1 text NOT NULL,
            address2 text
        );
        """
        self.assertEqual(
            linter.lint_migration_text(
                "storage/sql/migrations/20261228000105_allowed_repeating_group.sql",
                pragma_sql,
            ),
            [],
        )

    def test_rejects_unconstrained_polymorphic_ref_and_accepts_constrained_or_exclusive_arc(
        self,
    ) -> None:
        # Módulo 08: par polimórfico <prefix>_type + <prefix>_id/_uuid sem CHECK (... IN (...)).
        unsafe_target_sql = """
        SET lock_timeout = '5s';

        CREATE TABLE audit_links_bad (
            id uuid PRIMARY KEY DEFAULT arkhe_uuidv7(),
            target_type text NOT NULL,
            target_id uuid NOT NULL
        );
        """
        findings_target = linter.lint_migration_text(
            "storage/sql/migrations/20261228000106_bad_polymorphic_target.sql",
            unsafe_target_sql,
        )
        self.assertEqual(
            [f.rule for f in findings_target],
            [
                linter.RULE_POLYMORPHIC_ASSOCIATION_FORBIDDEN,
                linter.RULE_UNCONSTRAINED_POLYMORPHIC_REF,
            ],
        )

        unsafe_commentable_sql = """
        SET lock_timeout = '5s';

        CREATE TABLE comments_bad (
            id uuid PRIMARY KEY DEFAULT arkhe_uuidv7(),
            commentable_type text NOT NULL CHECK (btrim(commentable_type) <> ''),
            commentable_id uuid NOT NULL,
            body text NOT NULL
        );
        """
        findings_commentable = linter.lint_migration_text(
            "storage/sql/migrations/20261228000107_bad_polymorphic_commentable.sql",
            unsafe_commentable_sql,
        )
        self.assertEqual(
            [f.rule for f in findings_commentable],
            [
                linter.RULE_POLYMORPHIC_ASSOCIATION_FORBIDDEN,
                linter.RULE_UNCONSTRAINED_POLYMORPHIC_REF,
            ],
        )

        unsafe_uuid_polymorphic_sql = """
        SET lock_timeout = '5s';

        CREATE TABLE entity_links_bad (
            id uuid PRIMARY KEY DEFAULT arkhe_uuidv7(),
            entity_type text NOT NULL,
            entity_uuid uuid NOT NULL
        );
        """
        findings_uuid = linter.lint_migration_text(
            "storage/sql/migrations/20261228000107b_bad_polymorphic_uuid.sql",
            unsafe_uuid_polymorphic_sql,
        )
        self.assertEqual(
            [f.rule for f in findings_uuid],
            [linter.RULE_UNCONSTRAINED_POLYMORPHIC_REF],
        )

        # Positivo 1: padrão wormgraph com CHECK (object_type IN (...)) e opt-out de POLYMORPHIC_ASSOCIATION_FORBIDDEN.
        safe_wormgraph_pattern_sql = """
        -- zero-downtime-allow: POLYMORPHIC_ASSOCIATION_FORBIDDEN (ledger imutável com discriminador fechado CHECK IN)
        SET lock_timeout = '5s';

        CREATE TABLE work_objects_v2 (
            tenant_id text NOT NULL,
            object_type text NOT NULL CHECK (object_type IN ('WorkIntent', 'WorkerExecutionRecord')),
            object_id uuid NOT NULL,
            object_digest bytea NOT NULL CHECK (octet_length(object_digest) = 32),
            PRIMARY KEY (tenant_id, object_type, object_id)
        );
        """
        self.assertEqual(
            linter.lint_migration_text(
                "storage/sql/migrations/20261228000108_good_constrained_polymorphic.sql",
                safe_wormgraph_pattern_sql,
            ),
            [],
        )

        # Positivo 2: padrão Exclusive Arc (FKs nullable + CHECK (num_nonnulls(...) = 1)).
        safe_exclusive_arc_sql = """
        SET lock_timeout = '5s';

        CREATE TABLE payment_allocations (
            id uuid PRIMARY KEY DEFAULT arkhe_uuidv7(),
            order_id uuid REFERENCES orders(id) ON DELETE RESTRICT,
            invoice_id uuid REFERENCES invoices(id) ON DELETE RESTRICT,
            CHECK (num_nonnulls(order_id, invoice_id) = 1)
        );
        """
        self.assertEqual(
            linter.lint_migration_text(
                "storage/sql/migrations/20261228000109_good_exclusive_arc.sql",
                safe_exclusive_arc_sql,
            ),
            [],
        )

        # Positivo 3: metadados de proveniência (source_event_id + source_event_type) como em
        # 20261228000012_revenue_analytics_scd2_and_mvs.sql não disparam UNCONSTRAINED_POLYMORPHIC_REF.
        safe_provenance_sql = """
        -- zero-downtime-allow: POLYMORPHIC_ASSOCIATION_FORBIDDEN (metadados de proveniência Stripe em dimensão SCD2)
        SET lock_timeout = '5s';

        CREATE TABLE dim_subscription_provenance (
            version_id bigserial PRIMARY KEY,
            tenant_id text NOT NULL,
            source_event_id text,
            source_event_type text
        );
        """
        self.assertEqual(
            linter.lint_migration_text(
                "storage/sql/migrations/20261228000110_good_provenance_metadata.sql",
                safe_provenance_sql,
            ),
            [],
        )

        # Positivo 4: pragma explícito libera exceção documentada.
        pragma_sql = """
        -- zero-downtime-allow: UNCONSTRAINED_POLYMORPHIC_REF (catálogo dinâmico validado por trigger)
        SET lock_timeout = '5s';

        CREATE TABLE dynamic_attachments (
            id uuid PRIMARY KEY DEFAULT arkhe_uuidv7(),
            attachable_type text NOT NULL,
            attachable_uuid uuid NOT NULL
        );
        """
        self.assertEqual(
            linter.lint_migration_text(
                "storage/sql/migrations/20261228000111_allowed_polymorphic.sql",
                pragma_sql,
            ),
            [],
        )

    def test_cloud_billing_revenue_analytics_scd2_and_mvs_passes_zero_downtime_gate(self) -> None:
        for mig_name in (
            "20261228000012_revenue_analytics_scd2_and_mvs.sql",
            "20261228000013_revenue_analytics_mv_views_and_refresh.sql",
            "20261228000014_harden_revenue_analytics_rls_and_cohorts.sql",
            "20261228000015_revenue_analytics_role_and_mrr_rpc.sql",
        ):
            mig_path = ROOT / "packaging" / "core" / "deploy" / "cloud" / "migrations" / mig_name
            self.assertTrue(mig_path.is_file(), f"migração analítica ausente: {mig_path}")
            sql = mig_path.read_text(encoding="utf-8")
            findings = linter.lint_migration_text(
                f"packaging/core/deploy/cloud/migrations/{mig_name}",
                sql,
            )
            self.assertEqual(
                findings,
                [],
                f"{mig_name} deve passar sem violações: {findings}",
            )
        sql_12 = (
            ROOT
            / "packaging"
            / "core"
            / "deploy"
            / "cloud"
            / "migrations"
            / "20261228000012_revenue_analytics_scd2_and_mvs.sql"
        ).read_text(encoding="utf-8")
        self.assertIn("dim_tenant_subscription_scd2", sql_12)
        self.assertIn("fact_billing_revenue_events", sql_12)
        self.assertIn("mv_tenant_mrr_monthly", sql_12)
        self.assertIn("mv_tenant_retention_cohort_monthly", sql_12)
        self.assertIn("FORCE ROW LEVEL SECURITY", sql_12)

    def test_stateful_lock_timeout_rejects_zero_default_late_and_reset_vectors(self) -> None:
        # 1. Vetores negativos de valor não-positivo, DEFAULT, negativos e unidades inválidas.
        invalid_set_vectors = [
            ("zero_quoted", "SET lock_timeout = '0';"),
            ("zero_ms", "SET lock_timeout = '0ms';"),
            ("zero_s", "SET lock_timeout = '0s';"),
            ("zero_min", "SET lock_timeout = '0min';"),
            ("zero_unquoted", "SET lock_timeout = 0;"),
            ("default_unquoted", "SET lock_timeout = DEFAULT;"),
            ("set_config_zero", "SELECT set_config('lock_timeout', '0', true);"),
            ("negative_quoted", "SET lock_timeout = '-5s';"),
            ("negative_unquoted", "SET lock_timeout = -1;"),
            ("invalid_unit", "SET lock_timeout = '5sec';"),
        ]
        for label, stmt in invalid_set_vectors:
            with self.subTest(vector=label):
                self.assertIsNone(
                    linter._parse_positive_lock_timeout_ms(stmt.rstrip(";")),
                    f"parser deve rejeitar vetor inválido/não-positivo: {stmt}",
                )
                sql = f"{stmt}\nALTER TABLE users ADD COLUMN IF NOT EXISTS note TEXT;\n"
                findings = linter.lint_migration_text(f"20261228000010_{label}.sql", sql)
                self.assertEqual(
                    [f.rule for f in findings],
                    [linter.RULE_MISSING_LOCK_TIMEOUT],
                    f"vetor {label} deve falhar fechado com MISSING_LOCK_TIMEOUT",
                )
                self.assertEqual(findings[0].line, 2)

        # 2. SET lock_timeout positivo declarado APÓS o DDL não protege o DDL anterior.
        late_timeout_sql = (
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS note TEXT;\nSET lock_timeout = '2s';\n"
        )
        late_findings = linter.lint_migration_text("20261228000011_late_lt.sql", late_timeout_sql)
        self.assertEqual([f.rule for f in late_findings], [linter.RULE_MISSING_LOCK_TIMEOUT])
        self.assertEqual(late_findings[0].line, 1)

        # 3. RESET lock_timeout / RESET ALL / sobrescrita para '0' ou DEFAULT antes de ALTER TABLE falha fechado.
        for label, disarm_stmt in (
            ("reset_lock_timeout", "RESET lock_timeout;"),
            ("reset_all", "RESET ALL;"),
            ("override_zero", "SET lock_timeout = '0';"),
            ("override_default", "SET LOCAL lock_timeout TO DEFAULT;"),
        ):
            with self.subTest(disarm=label):
                sql = (
                    "SET LOCAL lock_timeout = '2s';\n"
                    "ALTER TABLE users ADD COLUMN IF NOT EXISTS safe_col TEXT;\n"
                    f"{disarm_stmt}\n"
                    "ALTER TABLE users ADD COLUMN IF NOT EXISTS unsafe_col TEXT;\n"
                )
                findings = linter.lint_migration_text(f"20261228000012_{label}.sql", sql)
                self.assertEqual(
                    [f.rule for f in findings],
                    [linter.RULE_MISSING_LOCK_TIMEOUT],
                    f"{label} deve desativar lock_timeout e falhar no DDL subsequente",
                )
                self.assertEqual(findings[0].line, 4)

    def test_stateful_lock_timeout_accepts_positive_timeout_before_ddl(self) -> None:
        positive_vectors = [
            ("set_local_seconds", "SET LOCAL lock_timeout = '2s';", 2000),
            ("set_to_milliseconds", "SET lock_timeout TO '500ms';", 500),
            ("set_session_bare_ms", "SET SESSION lock_timeout = 1500;", 1500),
            ("set_config_seconds", "SELECT set_config('lock_timeout', '3s', true);", 3000),
        ]
        for label, stmt, expected_ms in positive_vectors:
            with self.subTest(vector=label):
                self.assertEqual(
                    linter._parse_positive_lock_timeout_ms(stmt.rstrip(";")),
                    expected_ms,
                )
                sql = f"{stmt}\nALTER TABLE users ADD COLUMN IF NOT EXISTS note TEXT;\n"
                self.assertEqual(
                    linter.lint_migration_text(f"20261228000020_{label}.sql", sql),
                    [],
                    f"vetor positivo {label} deve ser aceito",
                )

        # Reativação após RESET lock_timeout protege o segundo DDL.
        rearmed_sql = (
            "SET LOCAL lock_timeout = '2s';\n"
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS first_col TEXT;\n"
            "RESET lock_timeout;\n"
            "SET lock_timeout TO '500ms';\n"
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS second_col TEXT;\n"
        )
        self.assertEqual(
            linter.lint_migration_text("20261228000021_rearmed.sql", rearmed_sql),
            [],
        )

    def test_rejects_non_positive_default_or_late_lock_timeout(self) -> None:
        # 1. Valores não positivos (0, 0ms, 0s, negativo), DEFAULT e unidades inválidas falham fechado.
        invalid_lock_timeouts = (
            "SET lock_timeout = 0;",
            "SET lock_timeout = '0';",
            "SET lock_timeout = '0ms';",
            "SET lock_timeout = 0ms;",
            "SET LOCAL lock_timeout = '0s';",
            "SET lock_timeout = '0min';",
            "SET lock_timeout = DEFAULT;",
            "SET lock_timeout TO DEFAULT;",
            "SET LOCAL lock_timeout = 'DEFAULT';",
            "SET lock_timeout = '-5s';",
            "SET lock_timeout = '5h';",
            "SELECT set_config('lock_timeout', '0', true);",
            "SELECT set_config('lock_timeout', '0ms', true);",
            "SELECT set_config('lock_timeout', 'DEFAULT', true);",
        )
        for stmt in invalid_lock_timeouts:
            sql = (
                f"{stmt}\nCREATE TABLE IF NOT EXISTS lock_timeout_probe (id BIGINT PRIMARY KEY);\n"
            )
            findings = linter.lint_migration_text("20261228000006_bad_lock_timeout.sql", sql)
            self.assertEqual(
                [f.rule for f in findings],
                [linter.RULE_MISSING_LOCK_TIMEOUT],
                f"declaração inválida de lock_timeout deve falhar fechado: {stmt}",
            )

        # 2. SET lock_timeout válido declarado APÓS o primeiro DDL deve falhar fechado.
        late_sql = """
        CREATE TABLE IF NOT EXISTS lock_timeout_late_probe (id BIGINT PRIMARY KEY);
        SET lock_timeout = '5s';
        """
        late_findings = linter.lint_migration_text("20261228000007_late_lock_timeout.sql", late_sql)
        self.assertEqual(
            [f.rule for f in late_findings],
            [linter.RULE_MISSING_LOCK_TIMEOUT],
        )

        # 3. Valor inválido antes do primeiro DDL seguido de valor válido após o DDL continua falhando.
        invalid_before_valid_after_sql = """
        SET lock_timeout = '0ms';
        CREATE TABLE IF NOT EXISTS lock_timeout_mixed_probe (id BIGINT PRIMARY KEY);
        SET lock_timeout = '5s';
        """
        mixed_findings = linter.lint_migration_text(
            "20261228000008_mixed_lock_timeout.sql", invalid_before_valid_after_sql
        )
        self.assertEqual(
            [f.rule for f in mixed_findings],
            [linter.RULE_MISSING_LOCK_TIMEOUT],
        )

        # 4. Valores positivos válidos (ms, s, min ou inteiro positivo) antes do primeiro DDL passam.
        valid_lock_timeouts = (
            "SET lock_timeout = '500ms';",
            "SET LOCAL lock_timeout = '2s';",
            "SET SESSION lock_timeout TO '1min';",
            "SET lock_timeout = '2000';",
            "SET lock_timeout = 2000;",
            "SET lock_timeout = 5s;",
            "SELECT set_config('lock_timeout', '500ms', true);",
            "SELECT set_config('lock_timeout', '2000', false);",
        )
        for stmt in valid_lock_timeouts:
            sql = f"{stmt}\nCREATE TABLE IF NOT EXISTS lock_timeout_ok_probe (id BIGINT PRIMARY KEY);\n"
            findings = linter.lint_migration_text("20261228000009_ok_lock_timeout.sql", sql)
            self.assertEqual(
                findings,
                [],
                f"declaração válida de lock_timeout antes do DDL não deve falhar: {stmt}",
            )

    def test_set_local_lock_timeout_expires_after_commit(self) -> None:
        # SET LOCAL lock_timeout e set_config(..., true) expiram ao encerrar a transação (COMMIT / END).
        for label, setup_stmt, end_stmt in (
            ("set_local_commit", "SET LOCAL lock_timeout = '2s';", "COMMIT;"),
            ("set_local_commit_work", "SET LOCAL lock_timeout = '2s';", "COMMIT WORK;"),
            ("set_local_end", "SET LOCAL lock_timeout = '2s';", "END;"),
            ("set_local_end_tx", "SET LOCAL lock_timeout = '2s';", "END TRANSACTION;"),
            (
                "set_config_local_commit",
                "SELECT set_config('lock_timeout', '2s', true);",
                "COMMIT;",
            ),
        ):
            with self.subTest(vector=label):
                sql = (
                    "BEGIN;\n"
                    f"{setup_stmt}\n"
                    "ALTER TABLE users ADD COLUMN IF NOT EXISTS safe_col TEXT;\n"
                    f"{end_stmt}\n"
                    "ALTER TABLE users ADD COLUMN IF NOT EXISTS post_commit_col TEXT;\n"
                )
                findings = linter.lint_migration_text(f"20261228000030_{label}.sql", sql)
                self.assertEqual(
                    [f.rule for f in findings],
                    [linter.RULE_MISSING_LOCK_TIMEOUT],
                    f"{label} deve expirar escopo local após término de transação",
                )
                self.assertEqual(findings[0].line, 5)

    def test_set_local_lock_timeout_expires_after_rollback(self) -> None:
        # ROLLBACK encerra a transação e expira escopo local; ROLLBACK TO SAVEPOINT preserva escopo local.
        for label, setup_stmt, end_stmt in (
            ("set_local_rollback", "SET LOCAL lock_timeout = '2s';", "ROLLBACK;"),
            (
                "set_local_rollback_tx",
                "SET LOCAL lock_timeout = '2s';",
                "ROLLBACK TRANSACTION;",
            ),
            (
                "set_config_local_rollback",
                "SELECT set_config('lock_timeout', '2s', true);",
                "ROLLBACK;",
            ),
        ):
            with self.subTest(vector=label):
                sql = (
                    "BEGIN;\n"
                    f"{setup_stmt}\n"
                    f"{end_stmt}\n"
                    "ALTER TABLE users ADD COLUMN IF NOT EXISTS post_rollback_col TEXT;\n"
                )
                findings = linter.lint_migration_text(f"20261228000031_{label}.sql", sql)
                self.assertEqual(
                    [f.rule for f in findings],
                    [linter.RULE_MISSING_LOCK_TIMEOUT],
                    f"{label} deve expirar escopo local após ROLLBACK",
                )
                self.assertEqual(findings[0].line, 4)

        savepoint_sql = (
            "BEGIN;\n"
            "SET LOCAL lock_timeout = '2s';\n"
            "SAVEPOINT sp_before_ddl;\n"
            "ROLLBACK TO SAVEPOINT sp_before_ddl;\n"
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS still_protected_col TEXT;\n"
            "COMMIT;\n"
        )
        self.assertEqual(
            linter.lint_migration_text("20261228000032_savepoint.sql", savepoint_sql),
            [],
        )

    def test_set_session_lock_timeout_persists_across_commit(self) -> None:
        # SET [SESSION] lock_timeout e set_config(..., false) persistem através de COMMIT e ROLLBACK.
        for label, setup_stmt, end_stmt in (
            ("set_default_session_commit", "SET lock_timeout = '2s';", "COMMIT;"),
            ("set_session_commit", "SET SESSION lock_timeout = '2s';", "COMMIT;"),
            ("set_session_rollback", "SET SESSION lock_timeout = '2s';", "ROLLBACK;"),
            (
                "set_config_session_commit",
                "SELECT set_config('lock_timeout', '2s', false);",
                "COMMIT;",
            ),
        ):
            with self.subTest(vector=label):
                sql = (
                    "BEGIN;\n"
                    f"{setup_stmt}\n"
                    "ALTER TABLE users ADD COLUMN IF NOT EXISTS first_col TEXT;\n"
                    f"{end_stmt}\n"
                    "ALTER TABLE users ADD COLUMN IF NOT EXISTS second_col TEXT;\n"
                )
                self.assertEqual(
                    linter.lint_migration_text(f"20261228000033_{label}.sql", sql),
                    [],
                    f"{label} não deve gerar falso positivo para escopo de sessão",
                )

    def test_do_block_ddl_requires_lock_timeout(self) -> None:
        # 1. DDL direto dentro de bloco DO $$ sem lock_timeout ativo falha fechado.
        direct_ddl_sql = """
        DO $$
        BEGIN
            ALTER TABLE users ADD COLUMN IF NOT EXISTS note TEXT;
        END $$;
        """
        direct_findings = linter.lint_migration_text(
            "20261228000034_do_direct_ddl_no_lt.sql", direct_ddl_sql
        )
        self.assertEqual(
            [f.rule for f in direct_findings],
            [linter.RULE_MISSING_LOCK_TIMEOUT],
            "DDL direto dentro de DO $$ sem lock_timeout deve falhar fechado",
        )

        # 2. DDL via EXECUTE (string literal, format e dollar-quote) dentro de DO $$ sem lock_timeout falha fechado.
        for label, body in (
            ("execute_literal", "EXECUTE 'ALTER TABLE users ADD COLUMN IF NOT EXISTS note TEXT';"),
            (
                "execute_create_index",
                "EXECUTE 'CREATE INDEX CONCURRENTLY idx_users_hidden ON users (id)';",
            ),
            (
                "execute_format",
                "EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', 'users');",
            ),
            (
                "execute_dollar_quote",
                "EXECUTE $ddl$ CREATE TABLE IF NOT EXISTS tmp_probe (id BIGINT PRIMARY KEY) $ddl$;",
            ),
        ):
            with self.subTest(vector=label):
                sql = f"DO $$\nBEGIN\n    {body}\nEND $$;\n"
                findings = linter.lint_migration_text(f"20261228000035_{label}.sql", sql)
                self.assertEqual(
                    [f.rule for f in findings],
                    [linter.RULE_MISSING_LOCK_TIMEOUT],
                    f"EXECUTE DDL ({label}) dentro de DO $$ sem lock_timeout deve falhar fechado",
                )

        # 3. Bloco DO $$ após SET LOCAL expirado por COMMIT também exige novo lock_timeout.
        expired_do_sql = """
        BEGIN;
        SET LOCAL lock_timeout = '2s';
        COMMIT;
        DO $$
        BEGIN
            EXECUTE format('ALTER TABLE %I ADD COLUMN IF NOT EXISTS late_col TEXT', 'users');
        END $$;
        """
        expired_findings = linter.lint_migration_text(
            "20261228000036_do_expired_lt.sql", expired_do_sql
        )
        self.assertEqual([f.rule for f in expired_findings], [linter.RULE_MISSING_LOCK_TIMEOUT])

        # 4. lock_timeout ativo antes do DO $$ ou definido dentro do DO $$ antes do DDL passa.
        for label, sql in (
            (
                "outer_set_lock_timeout",
                (
                    "SET LOCAL lock_timeout = '2s';\n"
                    "DO $$\n"
                    "BEGIN\n"
                    "    ALTER TABLE users ADD COLUMN IF NOT EXISTS note TEXT;\n"
                    "    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', 'users');\n"
                    "END $$;\n"
                ),
            ),
            (
                "inner_set_local_lock_timeout",
                (
                    "DO $$\n"
                    "BEGIN\n"
                    "    SET LOCAL lock_timeout = '2s';\n"
                    "    ALTER TABLE users ADD COLUMN IF NOT EXISTS note TEXT;\n"
                    "END $$;\n"
                ),
            ),
            (
                "inner_perform_set_config",
                (
                    "DO $$\n"
                    "BEGIN\n"
                    "    PERFORM set_config('lock_timeout', '2s', true);\n"
                    "    EXECUTE 'ALTER TABLE users ADD COLUMN IF NOT EXISTS note TEXT';\n"
                    "END $$;\n"
                ),
            ),
            (
                "do_block_comment_and_dml_only",
                (
                    "DO $$\n"
                    "BEGIN\n"
                    "    -- ALTER TABLE users ADD COLUMN ignored TEXT;\n"
                    "    /* CREATE TABLE ignored_tbl (id BIGINT); */\n"
                    "    RAISE NOTICE 'ALTER TABLE users ADD COLUMN fake TEXT';\n"
                    "    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'arkhe_test_role') THEN\n"
                    "        CREATE ROLE arkhe_test_role NOLOGIN;\n"
                    "    END IF;\n"
                    "    PERFORM 1;\n"
                    "END $$;\n"
                ),
            ),
        ):
            with self.subTest(safe_vector=label):
                self.assertEqual(
                    linter.lint_migration_text(f"20261228000037_{label}.sql", sql),
                    [],
                    f"cenário seguro {label} não deve gerar falso positivo",
                )

    def test_do_block_execute_drop_column_requires_expand_contract(self) -> None:
        # 1. DROP COLUMN dentro de DO $$ (direto e via EXECUTE literal/format/concat) exige guarda contract.
        unsafe_vectors = (
            (
                "direct_drop_column",
                (
                    "SET lock_timeout = '2s';\n"
                    "DO $$\n"
                    "BEGIN\n"
                    "    IF EXISTS (SELECT 1 FROM pg_class WHERE relname = 'users') THEN\n"
                    "        ALTER TABLE users DROP COLUMN email;\n"
                    "    END IF;\n"
                    "END $$;\n"
                ),
            ),
            (
                "execute_literal_drop_column",
                (
                    "SET lock_timeout = '2s';\n"
                    "DO $$\n"
                    "BEGIN\n"
                    "    EXECUTE 'ALTER TABLE users DROP COLUMN IF EXISTS email';\n"
                    "END $$;\n"
                ),
            ),
            (
                "execute_format_drop_column",
                (
                    "SET lock_timeout = '2s';\n"
                    "DO $$\n"
                    "BEGIN\n"
                    "    EXECUTE format('ALTER TABLE %I DROP COLUMN %I', 'users', 'email');\n"
                    "END $$;\n"
                ),
            ),
            (
                "execute_concat_drop_column",
                (
                    "SET lock_timeout = '2s';\n"
                    "DO $$\n"
                    "DECLARE\n"
                    "    tbl TEXT := 'users';\n"
                    "    col TEXT := 'email';\n"
                    "BEGIN\n"
                    "    EXECUTE 'ALTER TABLE ' || quote_ident(tbl) || ' DROP COLUMN IF EXISTS ' || quote_ident(col);\n"
                    "END $$;\n"
                ),
            ),
        )
        for label, sql in unsafe_vectors:
            with self.subTest(vector=label):
                findings = linter.lint_migration_text(f"20261228000040_{label}.sql", sql)
                self.assertEqual(
                    [f.rule for f in findings],
                    [linter.RULE_UNSAFE_DROP_COLUMN],
                    f"vetor {label} deve falhar fechado com UNSAFE_DROP_COLUMN",
                )

        # 2. DROP COLUMN via EXECUTE sem lock_timeout deve reportar ambas as violações.
        both_violations_sql = """
        DO $$
        BEGIN
            EXECUTE 'ALTER TABLE users DROP COLUMN email';
        END $$;
        """
        both_findings = linter.lint_migration_text(
            "20261228000041_do_exec_drop_no_lt.sql", both_violations_sql
        )
        self.assertEqual(
            {f.rule for f in both_findings},
            {linter.RULE_MISSING_LOCK_TIMEOUT, linter.RULE_UNSAFE_DROP_COLUMN},
        )

        # 3. Pragma explícito da fase contract libera DROP COLUMN em DO $$, e falsos positivos não disparam.
        allowed_sql = """
        -- zero-downtime-allow: UNSAFE_DROP_COLUMN (fase contract: expand concluída em 20261220000010_users_email_v2.sql; sem referências ativas)
        SET lock_timeout = '2s';
        DO $$
        BEGIN
            EXECUTE 'ALTER TABLE users DROP COLUMN IF EXISTS email';
        END $$;
        """
        self.assertEqual(
            linter.lint_migration_text("20261228000042_do_contract_ok.sql", allowed_sql),
            [],
        )

        no_fp_sql = """
        SET lock_timeout = '2s';
        DO $$
        BEGIN
            -- EXECUTE 'ALTER TABLE users DROP COLUMN email';
            RAISE NOTICE 'ALTER TABLE users DROP COLUMN email';
            ALTER TABLE users DROP CONSTRAINT IF EXISTS users_legacy_chk;
            EXECUTE 'ALTER TABLE users DROP CONSTRAINT IF EXISTS users_old_chk';
            EXECUTE format('ALTER TABLE %I DROP CONSTRAINT IF EXISTS chk_legacy', 'users');
        END $$;
        """
        self.assertEqual(
            linter.lint_migration_text("20261228000043_do_no_fp.sql", no_fp_sql),
            [],
        )

    def test_rust_uuid_v4_static_check_rejects_unjustified_and_allows_security_token(self) -> None:
        unsafe_rust = """
        pub fn build_ids() -> (String, String) {
            let receipt_id = uuid::Uuid::new_v4().to_string();
            // uuidv4-allow: pk (não é token de segurança)
            let batch_id = Uuid::new_v4().to_string();
            // uuidv4-allow: security-token ()
            let empty_reason = uuid::Uuid::new_v4().to_string();
            (receipt_id, format!("{batch_id}-{empty_reason}"))
        }
        """
        findings = linter.lint_rust_uuid_v4_text("apps/arkhe-custody/src/sample.rs", unsafe_rust)
        self.assertEqual(
            [f.rule for f in findings],
            [
                linter.RULE_RUST_UUID_V4_UNJUSTIFIED,
                linter.RULE_RUST_UUID_V4_UNJUSTIFIED,
                linter.RULE_RUST_UUID_V4_UNJUSTIFIED,
            ],
        )

        safe_rust = """
        pub fn build_safe_ids() -> (String, String, String) {
            // Uuid::new_v4() em comentário não deve gerar falso positivo
            let note = "uuid::Uuid::new_v4() em literal não deve gerar falso positivo";
            let pk_id = uuid::Uuid::now_v7().to_string();
            // uuidv4-allow: security-token (token opaco de lease/fencing não usado como PK B-Tree)
            let claim_token = uuid::Uuid::new_v4().to_string();
            let inline_token = Uuid::new_v4().to_string(); // uuidv4-allow: security-token (nonce efêmero)
            (pk_id, claim_token, format!("{note}-{inline_token}"))
        }
        """
        self.assertEqual(
            linter.lint_rust_uuid_v4_text("apps/arkhe-ask/src/sample.rs", safe_rust),
            [],
        )

    def test_cli_check_rust_uuid_v4_enforces_persistence_modules(self) -> None:
        self.assertEqual(
            linter.DEFAULT_RUST_PERSISTENCE_DIRS,
            (
                "apps/arkhe-ask/src",
                "apps/arkhe-custody/src",
                "storage/sql/crates/arkhe-sql/src",
                "orchestration/arkhe-broker-daemon/src",
                "orchestration/arkhe-runtime/src",
                "integration/arkhe-bugbounty/src",
                "integration/arkhe-ritual/src",
            ),
        )
        # 1. Repositório real deve passar limpo com --check-rust-uuid-v4 após migração para UUIDv7.
        repo_proc = subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts/check_sql_migrations_zero_downtime.py"),
                "--check-rust-uuid-v4",
                "--format",
                "json",
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            repo_proc.returncode,
            0,
            f"gate --check-rust-uuid-v4 falhou no repositório real: {repo_proc.stdout}\n{repo_proc.stderr}",
        )
        repo_payload = json.loads(repo_proc.stdout)
        self.assertEqual(repo_payload["status"], "ok")
        self.assertEqual(repo_payload["violations"], [])
        for expected_file in (
            "orchestration/arkhe-broker-daemon/src/queue.rs",
            "orchestration/arkhe-runtime/src/preview/dispatch.rs",
            "integration/arkhe-bugbounty/src/postgres.rs",
            "integration/arkhe-ritual/src/store.rs",
        ):
            self.assertIn(
                expected_file,
                repo_payload["checked_files"],
                f"gate --check-rust-uuid-v4 deve auditar {expected_file}",
            )

        # 2. Diretório temporário com uso não justificado de Uuid::new_v4() deve falhar fechado.
        with tempfile.TemporaryDirectory() as tmpdir:
            repo = Path(tmpdir)
            mig_dir = repo / "migrations"
            mig_dir.mkdir(parents=True)
            (mig_dir / "20261229000001_ok.sql").write_text(
                "SET lock_timeout = '2s';\nCREATE TABLE ok_v7 (id uuid PRIMARY KEY DEFAULT arkhe_uuidv7());\n",
                encoding="utf-8",
            )
            rust_dir = repo / "apps/sample/src"
            rust_dir.mkdir(parents=True)
            (rust_dir / "repo.rs").write_text(
                "pub fn next_pk() -> String { uuid::Uuid::new_v4().to_string() }\n",
                encoding="utf-8",
            )

            fail_proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts/check_sql_migrations_zero_downtime.py"),
                    "--repo-root",
                    str(repo),
                    "--migrations-dir",
                    "migrations",
                    "--check-rust-uuid-v4",
                    "--rust-persistence-dir",
                    "apps/sample/src",
                    "--format",
                    "json",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(fail_proc.returncode, 1)
            fail_payload = json.loads(fail_proc.stdout)
            self.assertEqual(fail_payload["status"], "failed")
            self.assertEqual(
                [v["rule"] for v in fail_payload["violations"]],
                [linter.RULE_RUST_UUID_V4_UNJUSTIFIED],
            )

    def test_do_block_commit_resets_outer_local_lock_timeout(self) -> None:
        # 1. COMMIT/ROLLBACK dentro de DO $$ deve expirar SET LOCAL lock_timeout para DDL externo subsequente.
        for label, setup_stmt, tx_end_stmt in (
            ("set_local_do_commit", "SET LOCAL lock_timeout = '2s';", "COMMIT;"),
            ("set_local_do_commit_work", "SET LOCAL lock_timeout = '2s';", "COMMIT WORK;"),
            (
                "set_local_do_commit_and_chain",
                "SET LOCAL lock_timeout = '2s';",
                "COMMIT AND CHAIN;",
            ),
            ("set_local_do_rollback", "SET LOCAL lock_timeout = '2s';", "ROLLBACK;"),
            (
                "set_local_do_rollback_tx",
                "SET LOCAL lock_timeout = '2s';",
                "ROLLBACK TRANSACTION;",
            ),
            (
                "set_config_local_do_commit",
                "SELECT set_config('lock_timeout', '2s', true);",
                "COMMIT;",
            ),
        ):
            with self.subTest(vector=label):
                sql = (
                    f"{setup_stmt}\n"
                    "DO $$\n"
                    "BEGIN\n"
                    f"    {tx_end_stmt}\n"
                    "END $$;\n"
                    "ALTER TABLE users ADD COLUMN IF NOT EXISTS post_do_col TEXT;\n"
                )
                findings = linter.lint_migration_text(f"20261228000050_{label}.sql", sql)
                self.assertEqual(
                    [f.rule for f in findings],
                    [linter.RULE_MISSING_LOCK_TIMEOUT],
                    f"{label} deve expirar SET LOCAL lock_timeout para DDL externo após DO $$",
                )
                self.assertEqual(findings[0].line, 6)

        # 2. RESET lock_timeout / RESET ALL / SET lock_timeout = '0' dentro de DO $$ também propaga para fora.
        for label, inner_stmt in (
            ("reset_in_do", "RESET lock_timeout;"),
            ("reset_all_in_do", "RESET ALL;"),
            ("set_zero_in_do", "SET lock_timeout = '0';"),
        ):
            with self.subTest(vector=label):
                sql = (
                    "SET lock_timeout = '2s';\n"
                    "DO $$\n"
                    "BEGIN\n"
                    f"    {inner_stmt}\n"
                    "END $$;\n"
                    "ALTER TABLE users ADD COLUMN IF NOT EXISTS post_reset_col TEXT;\n"
                )
                findings = linter.lint_migration_text(f"20261229000002_{label}.sql", sql)
                self.assertEqual(
                    [f.rule for f in findings],
                    [linter.RULE_MISSING_LOCK_TIMEOUT],
                    f"{label} deve desarmar lock_timeout_scope fora de DO $$",
                )
                self.assertEqual(findings[0].line, 6)

        # 3. Bloco DO $$ sem COMMIT/ROLLBACK preserva SET LOCAL (END de bloco PL/pgSQL não encerra transação),
        #    SET SESSION sobrevive a COMMIT em DO $$ e SET LOCAL interno protege DDL subsequente.
        for label, sql in (
            (
                "set_local_preserved_without_tx_end",
                (
                    "SET LOCAL lock_timeout = '2s';\n"
                    "DO $$\n"
                    "BEGIN\n"
                    "    PERFORM 1;\n"
                    "END $$;\n"
                    "ALTER TABLE users ADD COLUMN IF NOT EXISTS safe_after_do TEXT;\n"
                ),
            ),
            (
                "set_session_survives_do_commit",
                (
                    "BEGIN;\n"
                    "SET SESSION lock_timeout = '2s';\n"
                    "DO $$\n"
                    "BEGIN\n"
                    "    COMMIT;\n"
                    "END $$;\n"
                    "ALTER TABLE users ADD COLUMN IF NOT EXISTS safe_session_after_do TEXT;\n"
                ),
            ),
            (
                "set_local_inside_do_protects_following_ddl",
                (
                    "DO $$\n"
                    "BEGIN\n"
                    "    SET LOCAL lock_timeout = '2s';\n"
                    "END $$;\n"
                    "ALTER TABLE users ADD COLUMN IF NOT EXISTS inner_lt_ok TEXT;\n"
                ),
            ),
        ):
            with self.subTest(safe_vector=label):
                self.assertEqual(
                    linter.lint_migration_text(f"20261228000051_{label}.sql", sql),
                    [],
                    f"{label} não deve gerar falso positivo de MISSING_LOCK_TIMEOUT",
                )

    def test_do_block_and_execute_enforce_blocking_ddl_and_dml_rules(self) -> None:
        # 1. Os 7 casos de DDL/DML bloqueante (direto em DO $$ e via EXECUTE) devem falhar fechado.
        unsafe_cases = (
            (
                "direct_non_concurrent_index",
                "CREATE INDEX idx_users_created ON users (created_at);",
                linter.RULE_NON_CONCURRENT_INDEX,
            ),
            (
                "execute_non_concurrent_index",
                "EXECUTE 'CREATE UNIQUE INDEX idx_users_email ON users (email)';",
                linter.RULE_NON_CONCURRENT_INDEX,
            ),
            (
                "direct_non_concurrent_drop_index",
                "DROP INDEX IF EXISTS idx_users_old;",
                linter.RULE_NON_CONCURRENT_DROP_INDEX,
            ),
            (
                "execute_non_concurrent_drop_index",
                "EXECUTE 'DROP INDEX IF EXISTS idx_users_old';",
                linter.RULE_NON_CONCURRENT_DROP_INDEX,
            ),
            (
                "execute_format_drop_index",
                "EXECUTE format('DROP INDEX IF EXISTS %I', 'idx_users_legacy');",
                linter.RULE_NON_CONCURRENT_DROP_INDEX,
            ),
            (
                "direct_blocking_add_constraint",
                "ALTER TABLE users ADD CONSTRAINT chk_users_email CHECK (email <> '');",
                linter.RULE_BLOCKING_ADD_CONSTRAINT,
            ),
            (
                "execute_blocking_add_constraint",
                "EXECUTE format('ALTER TABLE %I ADD CONSTRAINT chk_nonempty CHECK (email <> %L)', 'users', '');",
                linter.RULE_BLOCKING_ADD_CONSTRAINT,
            ),
            (
                "direct_unsafe_add_not_null",
                "ALTER TABLE users ADD COLUMN status TEXT NOT NULL;",
                linter.RULE_UNSAFE_ADD_NOT_NULL,
            ),
            (
                "execute_unsafe_add_not_null",
                "EXECUTE 'ALTER TABLE users ADD COLUMN status TEXT NOT NULL';",
                linter.RULE_UNSAFE_ADD_NOT_NULL,
            ),
            (
                "direct_blocking_set_not_null",
                "ALTER TABLE users ALTER COLUMN email SET NOT NULL;",
                linter.RULE_BLOCKING_SET_NOT_NULL,
            ),
            (
                "execute_blocking_set_not_null",
                "EXECUTE format('ALTER TABLE %I ALTER COLUMN %I SET NOT NULL', 'users', 'email');",
                linter.RULE_BLOCKING_SET_NOT_NULL,
            ),
            (
                "direct_blocking_alter_column_type",
                "ALTER TABLE users ALTER COLUMN payload SET DATA TYPE TEXT;",
                linter.RULE_BLOCKING_ALTER_COLUMN_TYPE,
            ),
            (
                "execute_blocking_alter_column_type",
                "EXECUTE 'ALTER TABLE users ALTER COLUMN payload TYPE TEXT';",
                linter.RULE_BLOCKING_ALTER_COLUMN_TYPE,
            ),
            (
                "direct_unpaginated_update",
                "UPDATE users SET active = false WHERE active IS NULL;",
                linter.RULE_UNPAGINATED_UPDATE,
            ),
            (
                "execute_unpaginated_update",
                "EXECUTE format('UPDATE %I SET status = ''active'' WHERE status IS NULL', 'users');",
                linter.RULE_UNPAGINATED_UPDATE,
            ),
            (
                "direct_unpaginated_delete",
                "DELETE FROM users WHERE archived = true;",
                linter.RULE_UNPAGINATED_UPDATE,
            ),
            (
                "execute_unpaginated_delete",
                "EXECUTE 'DELETE FROM ' || quote_ident('users') || ' WHERE archived = true';",
                linter.RULE_UNPAGINATED_UPDATE,
            ),
        )
        for label, inner_stmt, expected_rule in unsafe_cases:
            with self.subTest(vector=label):
                sql = f"SET lock_timeout = '2s';\nDO $$\nBEGIN\n    {inner_stmt}\nEND $$;\n"
                findings = linter.lint_migration_text(f"20261228000060_{label}.sql", sql)
                self.assertEqual(
                    [f.rule for f in findings],
                    [expected_rule],
                    f"vetor {label} dentro de DO $$ deve falhar fechado com {expected_rule}",
                )

        # 2. Regressão segura: operações zero-downtime em DO $$ (NOT VALID, DEFAULT NOT NULL,
        #    DROP INDEX CONCURRENTLY, GRANT UPDATE, ON CONFLICT DO UPDATE, backfill paginado com
        #    `WITH batch ... LIMIT`, literais em EXECUTE/RAISE NOTICE e índices sobre tabela criada
        #    no mesmo bloco DO $$) passam sem falso positivo.
        safe_do_sql = """
        SET LOCAL lock_timeout = '2s';
        DO $$
        DECLARE
            updated_rows INTEGER;
            part_name TEXT;
            idx_name TEXT;
        BEGIN
            ALTER TABLE users ADD CONSTRAINT users_chk CHECK (email <> '') NOT VALID;
            ALTER TABLE users ADD COLUMN IF NOT EXISTS safe_col TEXT DEFAULT '' NOT NULL;
            DROP INDEX CONCURRENTLY IF EXISTS idx_users_safe;
            GRANT SELECT, INSERT, UPDATE ON users TO arkhe_ask_app;
            INSERT INTO users (id, email)
            VALUES (1, 'a@example.com')
            ON CONFLICT (id) DO UPDATE SET email = EXCLUDED.email;
            EXECUTE 'ALTER TABLE users ADD COLUMN IF NOT EXISTS note TEXT DEFAULT ''SET NOT NULL''';
            RAISE NOTICE 'DROP INDEX idx_fake; UPDATE users SET status = ''x''';

            CREATE TABLE staging_chunks (
                tenant_id TEXT NOT NULL,
                id TEXT NOT NULL
            ) PARTITION BY HASH (tenant_id);

            part_name := 'staging_chunks_p00';
            idx_name := 'staging_chunks_p00_idx';
            EXECUTE format(
                'CREATE TABLE %I PARTITION OF staging_chunks FOR VALUES WITH (MODULUS 16, REMAINDER 0)',
                part_name
            );
            CREATE UNIQUE INDEX staging_chunks_tenant_id_idx ON staging_chunks (tenant_id, id);
            EXECUTE format('CREATE INDEX %I ON %I (id)', idx_name, part_name);

            LOOP
                WITH batch AS (
                    SELECT ctid
                    FROM custody_records
                    WHERE saga_status IS NULL
                    LIMIT 1000
                )
                UPDATE custody_records cr
                SET saga_status = 'ready'
                FROM batch
                WHERE cr.ctid = batch.ctid;

                GET DIAGNOSTICS updated_rows = ROW_COUNT;
                EXIT WHEN updated_rows = 0;
            END LOOP;
        END $$;
        """
        self.assertEqual(
            linter.lint_migration_text(
                "20261228000061_do_safe_batch_and_new_table.sql", safe_do_sql
            ),
            [],
        )

    def test_rejects_repeating_column_group_and_allows_normalized_or_opt_out(self) -> None:
        unsafe_sql = """
        SET lock_timeout = '5s';

        CREATE TABLE bad_1nf_contacts (
            id uuid PRIMARY KEY DEFAULT arkhe_uuidv7(),
            tenant_id text NOT NULL,
            tag1 text,
            tag2 text,
            phone_1 text,
            phone_2 text,
            phone_3 text,
            approver_1_id uuid,
            approver_2_id uuid
        );

        DO $$
        BEGIN
            CREATE TABLE bad_1nf_in_do (
                id uuid PRIMARY KEY DEFAULT arkhe_uuidv7(),
                slot_0 text,
                slot_1 text
            );
        END $$;
        """
        findings = linter.lint_migration_text(
            "storage/sql/migrations/20261229000100_bad_1nf.sql",
            unsafe_sql,
        )
        self.assertEqual(
            [f.rule for f in findings],
            [
                linter.RULE_REPEATING_COLUMN_GROUP,
                linter.RULE_REPEATING_COLUMN_GROUP,
                linter.RULE_REPEATING_COLUMN_GROUP,
                linter.RULE_REPEATING_COLUMN_GROUP,
            ],
        )
        joined_messages = "\n".join(f.message for f in findings)
        self.assertIn("`tag1`, `tag2`", joined_messages)
        self.assertIn("`phone_1`, `phone_2`, `phone_3`", joined_messages)
        self.assertIn("`approver_1_id`, `approver_2_id`", joined_messages)
        self.assertIn("`slot_0`, `slot_1`", joined_messages)

        # Sem falsos positivos em colunas técnicas não sequenciais ou tabelas normalizadas 1:N.
        safe_sql = """
        SET lock_timeout = '5s';

        CREATE TABLE normalized_contacts (
            id uuid PRIMARY KEY DEFAULT arkhe_uuidv7(),
            tenant_id text NOT NULL,
            digest_sha256 bytea NOT NULL,
            digest_sha512 bytea,
            source_ipv4 inet,
            source_ipv6 inet,
            schema_v1 text
        );

        CREATE TABLE normalized_contact_tags (
            id uuid PRIMARY KEY DEFAULT arkhe_uuidv7(),
            contact_id uuid NOT NULL REFERENCES normalized_contacts(id) ON DELETE CASCADE,
            tag text NOT NULL
        );
        """
        self.assertEqual(
            linter.lint_migration_text(
                "storage/sql/migrations/20261229000101_good_1nf.sql",
                safe_sql,
            ),
            [],
        )

        # Opt-out explícito libera o grupo repetitivo quando justificado.
        opt_out_sql = """
        -- zero-downtime-allow: REPEATING_COLUMN_GROUP (layout fixo de 2 linhas de endereço postal exigido por integração fiscal)
        SET lock_timeout = '5s';

        CREATE TABLE fiscal_addresses (
            id uuid PRIMARY KEY DEFAULT arkhe_uuidv7(),
            address_line_1 text NOT NULL,
            address_line_2 text
        );
        """
        self.assertEqual(
            linter.lint_migration_text(
                "storage/sql/migrations/20261229000102_opt_out_1nf.sql",
                opt_out_sql,
            ),
            [],
        )

    def test_forbids_polymorphic_association_even_with_check_and_accepts_exclusive_arc(
        self,
    ) -> None:
        # 1. Par polimórfico <prefix>_type + <prefix>_id deve ser rejeitado MESMO com CHECK (... IN (...)).
        unsafe_with_check_sql = """
        SET lock_timeout = '5s';

        CREATE TABLE audit_comments (
            id uuid PRIMARY KEY DEFAULT arkhe_uuidv7(),
            tenant_id text NOT NULL,
            target_type text NOT NULL CHECK (target_type IN ('invoice', 'receipt')),
            target_id uuid NOT NULL,
            body text NOT NULL
        );

        DO $$
        BEGIN
            EXECUTE 'CREATE TABLE nested_links (
                id uuid PRIMARY KEY DEFAULT arkhe_uuidv7(),
                entity_type text NOT NULL CHECK (entity_type IN (''order'', ''payout'')),
                entity_id uuid NOT NULL
            )';
        END $$;
        """
        findings = linter.lint_migration_text(
            "storage/sql/migrations/20261229000110_bad_polymorphic.sql",
            unsafe_with_check_sql,
        )
        self.assertEqual(
            [f.rule for f in findings],
            [
                linter.RULE_POLYMORPHIC_ASSOCIATION_FORBIDDEN,
                linter.RULE_POLYMORPHIC_ASSOCIATION_FORBIDDEN,
            ],
        )
        self.assertIn("`target_type` + `target_id`", findings[0].message)
        self.assertIn("Exclusive Arc", findings[0].message)
        self.assertIn("num_nonnulls", findings[0].message)
        self.assertIn("`entity_type` + `entity_id`", findings[1].message)

        # 2. Exclusive Arc (FKs nullable distintas + CHECK (num_nonnulls(...) = 1)) e colunas isoladas passam.
        exclusive_arc_sql = """
        SET lock_timeout = '5s';

        CREATE TABLE audit_comments_exclusive_arc (
            id uuid PRIMARY KEY DEFAULT arkhe_uuidv7(),
            tenant_id text NOT NULL,
            invoice_id uuid REFERENCES invoices(id) ON DELETE CASCADE,
            receipt_id uuid REFERENCES receipts(id) ON DELETE CASCADE,
            body text NOT NULL,
            CHECK (num_nonnulls(invoice_id, receipt_id) = 1)
        );

        CREATE TABLE non_polymorphic_events (
            id uuid PRIMARY KEY DEFAULT arkhe_uuidv7(),
            tenant_id text NOT NULL,
            evidence_type text NOT NULL,
            type text NOT NULL
        );
        """
        self.assertEqual(
            linter.lint_migration_text(
                "storage/sql/migrations/20261229000111_good_exclusive_arc.sql",
                exclusive_arc_sql,
            ),
            [],
        )

        # 3. Opt-out explícito via `-- zero-downtime-allow: POLYMORPHIC_ASSOCIATION_FORBIDDEN` libera tabela de ledger/auditoria.
        opt_out_sql = """
        -- zero-downtime-allow: POLYMORPHIC_ASSOCIATION_FORBIDDEN (ledger imutável endereçado por digest heterogêneo sem FK por tabela)
        SET lock_timeout = '5s';

        CREATE TABLE immutable_ledger_refs (
            tenant_id text NOT NULL,
            object_type text NOT NULL CHECK (object_type IN ('WorkIntent', 'WorkerExecutionRecord')),
            object_id bytea NOT NULL CHECK (octet_length(object_id) = 32),
            PRIMARY KEY (tenant_id, object_type, object_id)
        );
        """
        self.assertEqual(
            linter.lint_migration_text(
                "storage/sql/migrations/20261229000112_opt_out_polymorphic.sql",
                opt_out_sql,
            ),
            [],
        )

    def test_ast_rules_contract_in_known_rules_and_allow_pragmas(self) -> None:
        self.assertEqual(linter.RULE_TIMESTAMP_WITHOUT_TZ, "TIMESTAMP_WITHOUT_TZ")
        self.assertEqual(linter.RULE_FK_MISSING_ON_DELETE, "FK_MISSING_ON_DELETE")
        self.assertIn(linter.RULE_TIMESTAMP_WITHOUT_TZ, linter.KNOWN_RULES)
        self.assertIn(linter.RULE_FK_MISSING_ON_DELETE, linter.KNOWN_RULES)
        self.assertIn(linter.RULE_TIMESTAMP_WITHOUT_TZ, linter.RULE_ENUM)
        self.assertIn(linter.RULE_FK_MISSING_ON_DELETE, linter.RULE_ENUM)
        self.assertEqual(linter.RULE_SQL_AST_BACKEND_REQUIRED, "SQL_AST_BACKEND_REQUIRED")
        self.assertEqual(linter.ENV_REQUIRE_SQL_AST, "ARKHE_REQUIRE_SQL_AST")
        self.assertEqual(linter.sql_ast_backend(), "pglast")
        self.assertFalse(hasattr(linter, "_inspect_relational_ddl_fallback"))

        allow_sql = (
            "-- zero-downtime-allow: TIMESTAMP_WITHOUT_TZ (compatibilidade legada documentada)\n"
            "-- zero-downtime-allow: FK_MISSING_ON_DELETE (restrição explícita revisada)\n"
            "SET lock_timeout = '5s';\n"
        )
        allowed, unknown_findings = linter._parse_allow_pragmas(
            "storage/sql/migrations/20261230000100_ast_contract.sql", allow_sql
        )
        self.assertEqual(unknown_findings, [])
        self.assertIn(linter.RULE_TIMESTAMP_WITHOUT_TZ, allowed)
        self.assertIn(linter.RULE_FK_MISSING_ON_DELETE, allowed)

    def test_fails_closed_when_pglast_is_unavailable(self) -> None:
        probe = (
            "import importlib.abc, sys\n"
            "class _BlockPglast(importlib.abc.MetaPathFinder):\n"
            "    def find_spec(self, fullname, path, target=None):\n"
            "        if fullname == 'pglast' or fullname.startswith('pglast.'):\n"
            "            raise ModuleNotFoundError(\"No module named 'pglast'\")\n"
            "        return None\n"
            "sys.meta_path.insert(0, _BlockPglast())\n"
            f"sys.path.insert(0, {str(ROOT / 'scripts')!r})\n"
            "import check_sql_migrations_zero_downtime\n"
        )
        res = subprocess.run(
            [sys.executable, "-c", probe],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(res.returncode, 0, "Import sem pglast deve falhar fechado (exit != 0)")
        self.assertIn("ImportError", res.stderr)
        self.assertIn("FAIL_CLOSED", res.stderr)
        self.assertIn("pglast>=7.0", res.stderr)

    def test_rejects_timestamp_without_tz_and_fk_missing_on_delete(self) -> None:
        unsafe_sql = """
        -- zero-downtime-allow: BLOCKING_ALTER_COLUMN_TYPE (teste isolado de TIMESTAMP_WITHOUT_TZ)
        SET lock_timeout = '5s';

        CREATE TABLE ledger_events_bad (
            id uuid PRIMARY KEY DEFAULT arkhe_uuidv7(),
            occurred_at timestamp NOT NULL,
            recorded_at timestamp(6) WITHOUT TIME ZONE,
            exported_at pg_catalog.timestamp,
            quoted_ts "timestamp" NOT NULL,
            pg_quoted_ts pg_catalog."timestamp",
            both_quoted_ts "pg_catalog"."timestamp",
            account_id uuid NOT NULL REFERENCES accounts(id),
            parent_id uuid REFERENCES ledger_events_bad(id) ON UPDATE CASCADE,
            batch_id uuid NOT NULL,
            CONSTRAINT fk_ledger_batch FOREIGN KEY (batch_id) REFERENCES batches(id)
        );

        ALTER TABLE ledger_events_bad
            ADD COLUMN IF NOT EXISTS settled_at timestamp,
            ADD COLUMN IF NOT EXISTS tenant_ref uuid REFERENCES tenants(id),
            ALTER COLUMN settled_at TYPE timestamp(3) WITHOUT TIME ZONE,
            ADD CONSTRAINT fk_ledger_actor FOREIGN KEY (actor_id) REFERENCES actors(id) NOT VALID;

        DO $$
        BEGIN
            CREATE TABLE do_bad_rel (
                id uuid PRIMARY KEY DEFAULT arkhe_uuidv7(),
                seen_at timestamp NOT NULL,
                owner_ref uuid REFERENCES owners(id)
            );
        END $$;
        """

        safe_sql = """
        SET lock_timeout = '5s';

        CREATE TABLE ledger_events_good (
            id uuid PRIMARY KEY DEFAULT arkhe_uuidv7(),
            occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
            updated_at timestamptz(6) NOT NULL DEFAULT clock_timestamp(),
            recorded_at timestamp WITH TIME ZONE NOT NULL DEFAULT now(),
            exported_at timestamp(3) WITH TIME ZONE,
            audited_at pg_catalog.timestamptz,
            "timestamp" timestamptz NOT NULL DEFAULT clock_timestamp(),
            note text NOT NULL DEFAULT 'TIMESTAMP WITHOUT TIME ZONE',
            doc text DEFAULT 'REFERENCES fake_table(id)',
            epoch_secs bigint GENERATED ALWAYS AS (
                EXTRACT(EPOCH FROM occurred_at AT TIME ZONE 'UTC')
            ) STORED,
            account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
            parent_id uuid REFERENCES ledger_events_good(id) ON UPDATE CASCADE ON DELETE SET NULL,
            owner_id uuid REFERENCES owners(id) ON DELETE CASCADE,
            fallback_id uuid REFERENCES fallbacks(id) ON DELETE SET DEFAULT,
            explicit_no_action_id uuid REFERENCES refs(id) ON DELETE NO ACTION,
            batch_id uuid NOT NULL,
            CONSTRAINT fk_ledger_batch FOREIGN KEY (batch_id) REFERENCES batches(id) ON DELETE RESTRICT
        );

        ALTER TABLE ledger_events_good
            ADD COLUMN IF NOT EXISTS settled_at timestamptz,
            ADD COLUMN IF NOT EXISTS verified_at timestamp(3) WITH TIME ZONE,
            ADD COLUMN IF NOT EXISTS tenant_ref uuid REFERENCES tenants(id) ON DELETE CASCADE,
            ADD CONSTRAINT fk_ledger_actor FOREIGN KEY (actor_id) REFERENCES public.actors(id) ON DELETE NO ACTION NOT VALID;
        """

        opt_out_sql = """
        -- zero-downtime-allow: TIMESTAMP_WITHOUT_TZ (calendário fiscal local sem timezone)
        -- zero-downtime-allow: FK_MISSING_ON_DELETE (política padrão auditada em revisão)
        SET lock_timeout = '5s';

        CREATE TABLE local_fiscal_events (
            id uuid PRIMARY KEY DEFAULT arkhe_uuidv7(),
            local_ts timestamp NOT NULL,
            account_id uuid REFERENCES accounts(id)
        );
        """

        def _assert_contract(mode_label: str) -> None:
            findings = linter.lint_migration_text(
                f"storage/sql/migrations/20261230000101_unsafe_{mode_label}.sql",
                unsafe_sql,
            )
            ts_findings = [f for f in findings if f.rule == linter.RULE_TIMESTAMP_WITHOUT_TZ]
            fk_findings = [f for f in findings if f.rule == linter.RULE_FK_MISSING_ON_DELETE]
            other_findings = [
                f
                for f in findings
                if f.rule
                not in {linter.RULE_TIMESTAMP_WITHOUT_TZ, linter.RULE_FK_MISSING_ON_DELETE}
            ]
            self.assertEqual(
                other_findings, [], f"[{mode_label}] achados inesperados: {other_findings}"
            )
            self.assertEqual(
                len(ts_findings),
                9,
                f"[{mode_label}] esperadas 9 violações TIMESTAMP_WITHOUT_TZ, obtidas: {ts_findings}",
            )
            self.assertEqual(
                len(fk_findings),
                6,
                f"[{mode_label}] esperadas 6 violações FK_MISSING_ON_DELETE, obtidas: {fk_findings}",
            )
            joined_ts = "\n".join(f.message for f in ts_findings)
            self.assertIn("`ledger_events_bad.occurred_at`", joined_ts)
            self.assertIn("`ledger_events_bad.recorded_at`", joined_ts)
            self.assertIn("`ledger_events_bad.exported_at`", joined_ts)
            self.assertIn("`ledger_events_bad.quoted_ts`", joined_ts)
            self.assertIn("`ledger_events_bad.pg_quoted_ts`", joined_ts)
            self.assertIn("`ledger_events_bad.both_quoted_ts`", joined_ts)
            self.assertIn("`ledger_events_bad.settled_at`", joined_ts)
            self.assertIn("`do_bad_rel.seen_at`", joined_ts)

            joined_fk = "\n".join(f.message for f in fk_findings)
            self.assertIn("`ledger_events_bad.account_id`", joined_fk)
            self.assertIn("`ledger_events_bad.parent_id`", joined_fk)
            self.assertIn("`ledger_events_bad.fk_ledger_batch`", joined_fk)
            self.assertIn("`ledger_events_bad.tenant_ref`", joined_fk)
            self.assertIn("`ledger_events_bad.fk_ledger_actor`", joined_fk)
            self.assertIn("`do_bad_rel.owner_ref`", joined_fk)

            self.assertEqual(
                linter.lint_migration_text(
                    f"storage/sql/migrations/20261230000102_safe_{mode_label}.sql",
                    safe_sql,
                ),
                [],
                f"[{mode_label}] migração conforme não deve disparar falsos positivos",
            )
            self.assertEqual(
                linter.lint_migration_text(
                    f"storage/sql/migrations/20261230000103_opt_out_{mode_label}.sql",
                    opt_out_sql,
                ),
                [],
                f"[{mode_label}] opt-out explícito deve ser respeitado",
            )

        # Valida exclusivamente o backend AST pglast obrigatório.
        self.assertEqual(linter.sql_ast_backend(), "pglast")
        _assert_contract("pglast")


class TestSqlMigrationsZeroDowntime(unittest.TestCase):
    def test_fallback_and_ast_reject_quoted_timestamp_without_tz(self) -> None:
        create_stmt = """
        CREATE TABLE quoted_ts_events (
            id uuid PRIMARY KEY DEFAULT arkhe_uuidv7(),
            occurred_at "timestamp" NOT NULL,
            recorded_at pg_catalog."timestamp",
            exported_at "pg_catalog"."timestamp"(6) NOT NULL,
            "timestamp" timestamptz NOT NULL DEFAULT clock_timestamp(),
            safe_tz "pg_catalog"."timestamptz" NOT NULL
        );
        """
        alter_stmt = """
        ALTER TABLE quoted_ts_events
            ADD COLUMN IF NOT EXISTS settled_at "timestamp",
            ADD COLUMN IF NOT EXISTS archived_at pg_catalog."timestamp",
            ALTER COLUMN settled_at TYPE "pg_catalog"."timestamp"(3);
        """
        unsafe_sql = (
            "-- zero-downtime-allow: BLOCKING_ALTER_COLUMN_TYPE "
            "(teste isolado de TIMESTAMP_WITHOUT_TZ com identificadores entre aspas)\n"
            "SET lock_timeout = '5s';\n"
            f"{create_stmt}\n"
            f"{alter_stmt}\n"
        )

        # 1. Exercita diretamente `_inspect_relational_ddl` (AST pglast) para CREATE TABLE e ALTER TABLE.
        create_inspection = linter._inspect_relational_ddl(create_stmt.strip())
        self.assertEqual(
            create_inspection.timestamp_without_tz,
            [
                ("quoted_ts_events", "occurred_at"),
                ("quoted_ts_events", "recorded_at"),
                ("quoted_ts_events", "exported_at"),
            ],
        )

        alter_inspection = linter._inspect_relational_ddl(alter_stmt.strip())
        self.assertEqual(
            alter_inspection.timestamp_without_tz,
            [
                ("quoted_ts_events", "settled_at"),
                ("quoted_ts_events", "archived_at"),
                ("quoted_ts_events", "settled_at"),
            ],
        )

        def _assert_lint_parity(mode_label: str) -> None:
            findings = linter.lint_migration_text(
                f"storage/sql/migrations/20261231000201_quoted_ts_{mode_label}.sql",
                unsafe_sql,
            )
            ts_findings = [f for f in findings if f.rule == linter.RULE_TIMESTAMP_WITHOUT_TZ]
            other_findings = [f for f in findings if f.rule != linter.RULE_TIMESTAMP_WITHOUT_TZ]
            self.assertEqual(
                other_findings, [], f"[{mode_label}] achados inesperados: {other_findings}"
            )
            self.assertEqual(
                len(ts_findings),
                6,
                f"[{mode_label}] esperadas 6 violações TIMESTAMP_WITHOUT_TZ, obtidas: {ts_findings}",
            )
            joined = "\n".join(f.message for f in ts_findings)
            self.assertIn("`quoted_ts_events.occurred_at`", joined)
            self.assertIn("`quoted_ts_events.recorded_at`", joined)
            self.assertIn("`quoted_ts_events.exported_at`", joined)
            self.assertIn("`quoted_ts_events.settled_at`", joined)
            self.assertIn("`quoted_ts_events.archived_at`", joined)
            self.assertNotIn("`quoted_ts_events.timestamp`", joined)
            self.assertNotIn("`quoted_ts_events.safe_tz`", joined)

        # 2. Valida exclusivamente no backend AST `pglast` obrigatório.
        self.assertEqual(linter.sql_ast_backend(), "pglast")
        _assert_lint_parity("pglast")

    def test_require_ast_fails_closed_when_pglast_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            repo = Path(tmpdir)
            mig_dir = repo / "storage/sql/migrations"
            mig_dir.mkdir(parents=True)
            (mig_dir / "20261231000202_ok.sql").write_text(
                "SET lock_timeout = '5s';\n"
                "CREATE TABLE ok_events (id uuid PRIMARY KEY DEFAULT arkhe_uuidv7());\n",
                encoding="utf-8",
            )

            # 1. Flag `--require-ast` falha fechado se o backend reportado não for `pglast`.
            clean_env = {k: v for k, v in os.environ.items() if k != linter.ENV_REQUIRE_SQL_AST}
            with (
                mock.patch.dict(os.environ, clean_env, clear=True),
                mock.patch.object(linter, "sql_ast_backend", return_value="fallback"),
            ):
                stdout_buf = io.StringIO()
                stderr_buf = io.StringIO()
                with (
                    contextlib.redirect_stdout(stdout_buf),
                    contextlib.redirect_stderr(stderr_buf),
                ):
                    rc = linter.main(
                        [
                            "--repo-root",
                            str(repo),
                            "--migrations-dir",
                            "storage/sql/migrations",
                            "--require-ast",
                            "--json",
                        ]
                    )
                self.assertNotEqual(rc, 0)
                payload = json.loads(stdout_buf.getvalue())
                self.assertEqual(payload["status"], "failed")
                self.assertEqual(payload["ast_backend"], "fallback")
                rules = [v["rule"] for v in payload["violations"]]
                self.assertIn(linter.RULE_SQL_AST_BACKEND_REQUIRED, rules)

            # 2. Variável `ARKHE_REQUIRE_SQL_AST=1` sem flag CLI também falha fechado se backend != `pglast`.
            with (
                mock.patch.dict(os.environ, {linter.ENV_REQUIRE_SQL_AST: "1"}, clear=False),
                mock.patch.object(linter, "sql_ast_backend", return_value="fallback"),
            ):
                stderr_buf = io.StringIO()
                with contextlib.redirect_stderr(stderr_buf):
                    rc_env = linter.main(
                        [
                            "--repo-root",
                            str(repo),
                            "--migrations-dir",
                            "storage/sql/migrations",
                        ]
                    )
                self.assertNotEqual(rc_env, 0)
                self.assertIn(linter.RULE_SQL_AST_BACKEND_REQUIRED, stderr_buf.getvalue())

            # 3. Com `pglast` obrigatório ativo, `--require-ast --json` retorna status="ok" e ast_backend="pglast".
            stdout_buf = io.StringIO()
            with contextlib.redirect_stdout(stdout_buf):
                rc_ok = linter.main(
                    [
                        "--repo-root",
                        str(repo),
                        "--migrations-dir",
                        "storage/sql/migrations",
                        "--require-ast",
                        "--json",
                    ]
                )
            self.assertEqual(rc_ok, 0)
            payload_ok = json.loads(stdout_buf.getvalue())
            self.assertEqual(payload_ok["status"], "ok")
            self.assertEqual(payload_ok["ast_backend"], "pglast")


def test_rejects_blocking_index_and_missing_lock_timeout() -> None:
    """Ponto de entrada compatível com pytest (::test_rejects_blocking_index_and_missing_lock_timeout)."""
    SqlMigrationsZeroDowntimeTests().test_rejects_blocking_index_and_missing_lock_timeout()


def test_rejects_duplicate_index_definition() -> None:
    """Ponto de entrada compatível com pytest (::test_rejects_duplicate_index_definition)."""
    SqlMigrationsZeroDowntimeTests().test_rejects_duplicate_index_definition()


def test_rejects_timestamp_without_tz_and_fk_missing_on_delete() -> None:
    """Ponto de entrada compatível com pytest (::test_rejects_timestamp_without_tz_and_fk_missing_on_delete)."""
    TestZeroDowntimeMigrationsLinter().test_rejects_timestamp_without_tz_and_fk_missing_on_delete()


if __name__ == "__main__":
    unittest.main()
