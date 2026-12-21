import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ASK_MIGRATIONS_DIR = ROOT / "apps" / "arkhe-ask" / "migrations"
ASK_SRC_DIR = ROOT / "apps" / "arkhe-ask" / "src"

CREATE_OUTBOX_PARTIAL_IDX_RE = re.compile(
    r"CREATE\s+INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?(?P<name>[a-zA-Z0-9_]+)\s+"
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

    def test_no_duplicate_outbox_partial_indexes(self) -> None:
        active_partial_indexes: set[str] = set()
        concurrently_dropped: set[str] = set()

        for path in self._sorted_migrations():
            sql = path.read_text(encoding="utf-8")
            for match in CREATE_OUTBOX_PARTIAL_IDX_RE.finditer(sql):
                active_partial_indexes.add(match.group("name"))
            for match in DROP_IDX_CONCURRENTLY_RE.finditer(sql):
                name = match.group("name")
                concurrently_dropped.add(name)
                active_partial_indexes.discard(name)

        self.assertIn("ask_verified_pending_idx", concurrently_dropped)
        self.assertIn("ask_verified_outbox_claimable_idx", concurrently_dropped)
        self.assertEqual(
            active_partial_indexes,
            {"ask_verified_claimable_idx"},
            "ask_verified_outbox must preserve only ask_verified_claimable_idx after cleanup",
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
            2,
            "expected at least 2 zero-downtime DROP INDEX CONCURRENTLY migrations",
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

        drop_migration = ASK_MIGRATIONS_DIR / "20261220000015_drop_dead_outbox_lease_columns.sql"
        self.assertTrue(drop_migration.exists(), f"missing {drop_migration}")
        sql = drop_migration.read_text(encoding="utf-8")
        self.assertIn("SET LOCAL lock_timeout = '2s'", sql)
        self.assertIn("REVOKE UPDATE (lease_expires_at)", sql)
        self.assertIn("REVOKE UPDATE (lease_owner)", sql)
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


if __name__ == "__main__":
    unittest.main()
