# Evidência do Gate de PostgreSQL 16 Descartável (2026-12-11)

- **Data (UTC):** `2026-12-11`
- **Commit base (`HEAD`):** `f5d158358d75ed7f69af53750737911335a1133a`
- **Motor PostgreSQL:** `PostgreSQL 16.16 (Debian 16.16-1.pgdg13+1) on x86_64-pc-linux-gnu` (`postgres:16` digest `sha256:ce81150802644ddfac1db4da9e63be6f2a3818aa6ee98a7a28838aeea65dc37a`), container Docker descartável removido após a execução (`docker rm -f -v`).
- **Toolchain Rust:** `rustc 1.96.0 (ac68faa20 2026-05-25)` (workspace `rust-toolchain.toml`).
- **Escopo:** Fecha o gate técnico delimitado em [`docs/PRODUCTION-READINESS-2026-10-24.md`](../../PRODUCTION-READINESS-2026-10-24.md) (linhas 29–33 e 67) ao executar todos os três testes de integração PostgreSQL anteriormente pulados e as auditorias de migração SQL/RLS/append-only contra um cluster PostgreSQL 16 descartável com roles de runtime restritas (`NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE`).

---

## 1. Gates Executados

| Gate / Teste | Comando | Resultado | Duração | Log | SHA-256 |
|---|---|---|---|---|---|
| Preview outbox e CLI | `cargo test --locked -p arkhe-runtime --test preview_postgres -- --ignored --nocapture` (`ARKHE_TEST_PREVIEW_ADMIN_DATABASE_URL`) | **PASS** (`1 passed, 0 failed, 0 ignored`, saída `0`) | `8.04s` | [`01-preview-postgres.log`](01-preview-postgres.log) | `f74dbb1016258ec1491414729585545d081aac25f47c1dd6c91f7a90d4a34a72` |
| Migrações SQL e auditorias | `arkhe-sql-migrate`: `migrate`, `checksum-verify`, `rls-audit`, `append-only-audit` | **PASS** (4/4 comandos com saída `0`) | — | [`04-sql-migrate-audits.log`](04-sql-migrate-audits.log) | `596e00cb12be2dbb4a8f4b83cfed53b832eaf1292c94e39c63189e3a8726ba5c` |
| Memo crash/kill/reabertura/RLS | `cargo test --locked -p arkhe-wormgraph --test memo_postgres -- --ignored --nocapture --test-threads=1` (`ARKHE_MEMO_DATABASE_URL`, `ARKHE_MEMO_TEST_ADMIN_URL`, `ARKHE_MEMO_EXAMPLE_BINARY`) | **PASS** (`1 passed, 0 failed, 0 ignored`, saída `0`) | `5.75s` | [`02-memo-postgres.log`](02-memo-postgres.log) | `8f0478e36211e3ab814f1ea0bd152822a0099f5da68f301b9c969891c143aa69` |
| Round-trip de checkpoint ancorado | `cargo test --locked -p arkhe-wormgraph --test postgres_regenerate -- --ignored --nocapture` (`ARKHE_TEST_RUNTIME_DATABASE_URL`) | **PASS** (`1 passed, 0 failed, 0 ignored`, saída `0`) | `0.13s` | [`03-postgres-regenerate.log`](03-postgres-regenerate.log) | `59461b20b4b87321f8d02593defff98beefa83e90eba184fe6e18c3241621092` |

---

## 2. Asserções Verificadas em `memo_postgres`

- `PASS writer forcibly terminated after committed receipt`
- `PASS reopened package byte equality, verification, idempotency and operation conflict`
- `PASS three-leaf graph, old checkpoint, tamper rejection and cross-tenant isolation`
- `PASS direct SQL read without tenant predicate is isolated by RLS`
- `PASS runtime append role cannot mutate stored packages`
- `PASS killed uncommitted writer leaves zero package/envelope/checkpoint rows`

---

## 3. Limites de Escopo (Honestidade Operacional)

- Esta execução roda contra um **container local descartável do PostgreSQL 16.16** com credenciais efêmeras (ocultadas dos logs) e zero reutilização de bancos de dados ou segredos de produção.
- O fechamento deste gate técnico delimitado **não** declara prontidão geral para produção, custódia de chaves KMS/HSM, operações de alertas/SLO em produção, infraestrutura multi-tenant em nuvem nem SLAs vendidos (`docs/PRODUCTION-READINESS-2026-10-24.md:L41-L67`).
- Os gates externos de lançamento **M1 / Gate 0** (execução independente por terceiros de `arkhe-verify-v0.1.0-alpha.1`) e **M4 / Gate 1** (primeiro cliente externo pagante com liquidação manual offline) permanecem **EM ABERTO**.
