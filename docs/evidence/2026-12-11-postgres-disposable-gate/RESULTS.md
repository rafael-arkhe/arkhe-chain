# Disposable PostgreSQL 16 Gate Evidence (2026-12-11)

- **Date (UTC):** `2026-12-11`
- **Base commit (`HEAD`):** `f5d158358d75ed7f69af53750737911335a1133a`
- **PostgreSQL engine:** `PostgreSQL 16.16 (Debian 16.16-1.pgdg13+1) on x86_64-pc-linux-gnu` (`postgres:16` digest `sha256:ce81150802644ddfac1db4da9e63be6f2a3818aa6ee98a7a28838aeea65dc37a`), disposable Docker container removed after execution (`docker rm -f -v`).
- **Rust toolchain:** `rustc 1.96.0 (ac68faa20 2026-05-25)` (workspace `rust-toolchain.toml`).
- **Scope:** Closes the delimited technical gate in [`docs/PRODUCTION-READINESS-2026-10-24.md`](../../PRODUCTION-READINESS-2026-10-24.md) (lines 29–33 and 67) by executing all three previously skipped PostgreSQL integration tests and SQL migration/RLS/append-only audits against a disposable PostgreSQL 16 cluster with restricted runtime roles (`NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE`).

---

## 1. Executed Gates

| Gate / Test | Command | Result | Duration | Log | SHA-256 |
|---|---|---|---|---|---|
| Preview outbox & CLI | `cargo test --locked -p arkhe-runtime --test preview_postgres -- --ignored --nocapture` (`ARKHE_TEST_PREVIEW_ADMIN_DATABASE_URL`) | **PASS** (`1 passed, 0 failed, 0 ignored`, exit `0`) | `8.04s` | [`01-preview-postgres.log`](01-preview-postgres.log) | `f74dbb1016258ec1491414729585545d081aac25f47c1dd6c91f7a90d4a34a72` |
| SQL migrations & audits | `arkhe-sql-migrate`: `migrate`, `checksum-verify`, `rls-audit`, `append-only-audit` | **PASS** (4/4 commands exit `0`) | — | [`04-sql-migrate-audits.log`](04-sql-migrate-audits.log) | `596e00cb12be2dbb4a8f4b83cfed53b832eaf1292c94e39c63189e3a8726ba5c` |
| Memo crash/kill/reopen/RLS | `cargo test --locked -p arkhe-wormgraph --test memo_postgres -- --ignored --nocapture --test-threads=1` (`ARKHE_MEMO_DATABASE_URL`, `ARKHE_MEMO_TEST_ADMIN_URL`, `ARKHE_MEMO_EXAMPLE_BINARY`) | **PASS** (`1 passed, 0 failed, 0 ignored`, exit `0`) | `5.75s` | [`02-memo-postgres.log`](02-memo-postgres.log) | `8f0478e36211e3ab814f1ea0bd152822a0099f5da68f301b9c969891c143aa69` |
| Anchored checkpoint round-trip | `cargo test --locked -p arkhe-wormgraph --test postgres_regenerate -- --ignored --nocapture` (`ARKHE_TEST_RUNTIME_DATABASE_URL`) | **PASS** (`1 passed, 0 failed, 0 ignored`, exit `0`) | `0.13s` | [`03-postgres-regenerate.log`](03-postgres-regenerate.log) | `59461b20b4b87321f8d02593defff98beefa83e90eba184fe6e18c3241621092` |

---

## 2. Verified Assertions in `memo_postgres`

- `PASS writer forcibly terminated after committed receipt`
- `PASS reopened package byte equality, verification, idempotency and operation conflict`
- `PASS three-leaf graph, old checkpoint, tamper rejection and cross-tenant isolation`
- `PASS direct SQL read without tenant predicate is isolated by RLS`
- `PASS runtime append role cannot mutate stored packages`
- `PASS killed uncommitted writer leaves zero package/envelope/checkpoint rows`

---

## 3. Scope Boundaries (Operational Honesty)

- This run executes against a **disposable local PostgreSQL 16.16 container** with ephemeral credentials (redacted from logs) and zero reuse of production databases or secrets.
- Closing this delimited technical gate does **not** claim general production readiness, KMS/HSM key custody, production alerting/SLO operations, multi-tenant cloud infrastructure, or sold SLAs (`docs/PRODUCTION-READINESS-2026-10-24.md:L41-L67`).
- External launch gates **M1 / Gate 0** (independent third-party execution of `arkhe-verify-v0.1.0-alpha.1`) and **M4 / Gate 1** (first external paying customer with manual offline settlement) remain **OPEN**.
