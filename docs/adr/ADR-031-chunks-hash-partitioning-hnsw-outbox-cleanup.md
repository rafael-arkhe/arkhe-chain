# ADR-031 — Particionamento HASH de `chunks`, tuning HNSW e limpeza zero-downtime da outbox

Status: Aceito
Data: 2026-12-20
Escopo: GLOBAL

## Contexto

A auditoria das migrações de `apps/arkhe-ask` (`002`, `003`, `008` e `009`) e do provedor `PgVectorStore` (`apps/arkhe-ask/src/providers/pgvector.rs`) identificou três problemas estruturais de desempenho, manutenção e previsibilidade de recall:

1. **Redundância e colunas órfãs em `ask_verified_outbox`:**
   - Existiam três índices parciais sobrepostos com predicado `WHERE published_at IS NULL`: `ask_verified_pending_idx` (migração `003`), `ask_verified_outbox_claimable_idx` (migração `008`) e `ask_verified_claimable_idx` (migração `009`).
   - As colunas `lease_expires_at` e `lease_owner` (migração `008`) tinham zero referências em `apps/arkhe-ask/src/`, tendo sido substituídas por `claimed_until` e `claim_token` (migração `009`).
2. **Tuning HNSW não configurável e parâmetros implícitos:**
   - `PgVectorStore::retrieve()` aplicava `SET LOCAL hnsw.iterative_scan = relaxed_order` sem definir `hnsw.ef_search`, dependendo do default global da extensão pgvector.
   - O índice HNSW global em `chunks` era criado sem parâmetros explícitos `WITH (m = 16, ef_construction = 128)`.
3. **Ausência de particionamento multi-tenant em `chunks`:**
   - A tabela `chunks` usava um único índice HNSW global para todos os tenants, aumentando a contenção de escrita e degradando o recall filtrado em bases multi-tenant.

## Decisão

### 1. Limpeza imediata (*delete first, then add*)

Antes de introduzir o particionamento, aplicam-se migrações zero-downtime:

- Remoção concorrente (`DROP INDEX CONCURRENTLY IF EXISTS`) dos dois índices parciais redundantes `ask_verified_pending_idx` e `ask_verified_outbox_claimable_idx`, preservando `ask_verified_claimable_idx`.
- Remoção das colunas mortas `lease_expires_at` e `lease_owner` em `ask_verified_outbox`.

### 2. Tuning HNSW configurável e parâmetros explícitos

- Expor `PgVectorSearchConfig { ef_search: u32, iterative_scan: IterativeScanMode }` em `apps/arkhe-ask/src/providers/pgvector.rs`.
- Carregar `ARKHE_ASK_PGVECTOR_EF_SEARCH` com valor padrão `40` e faixa validada `1..=1000` (fail-closed para valores fora da faixa ou inválidos).
- Aplicar `SET LOCAL hnsw.iterative_scan = ...` e `SELECT set_config('hnsw.ef_search', $1, true)` dentro da transação de consulta em `PgVectorStore::apply_search_settings()`, garantindo isolamento de sessão no pool de conexões.
- Padronizar criação e recriação de índices HNSW em `chunks` e suas partições com `WITH (m = 16, ef_construction = 128)`.

### 3. Particionamento HASH por `tenant_id` preservando `FORCE RLS`

Adotar estratégia *expand-and-contract* para migrar `chunks` para tabela particionada:

- **Expand:** criar `chunks_p PARTITION BY HASH (tenant_id)` com 16 partições iniciais (`chunks_p00` a `chunks_p15`, `MODULUS 16, REMAINDER 0..15`), mantendo `tenant_id TEXT` compatível com linhas legadas `NULL` e restrição `chunks_tenant_required` (`NOT VALID`), índice único `(tenant_id, id)` e índices HNSW locais por partição com `WITH (m = 16, ef_construction = 128)`.
- **Segurança RLS em profundidade:** ativar `ENABLE ROW LEVEL SECURITY`, `FORCE ROW LEVEL SECURITY`, política `tenant_isolation_chunks` (`tenant_id = ask_assert_tenant()`) e `REVOKE ALL ... FROM PUBLIC` tanto na tabela pai quanto em todas as 16 partições filhas, satisfazendo o scanner de catálogo deny-by-default (`arkhe-sql-migrate rls-audit` e `rls_isolation.rs`).
- **Backfill em lotes e swap atômico:** copiar registros de `chunks` para `chunks_p` em lotes ordenados por `ctid` (1000 linhas por lote), realizar cópia final de delta sob `SET LOCAL lock_timeout = '2s'`, validar contagem de registros, efetuar swap atômico (`chunks_p` -> `chunks`), descartar a tabela legada não particionada e preservar os nomes canônicos de índice `chunks_tenant_id_id_idx` e `chunks_embedding_idx`.

## Alternativas Rejeitadas

- **Manter índice HNSW único sem particionamento:** rejeitada porque a contenção de escrita e a filtragem pós-índice por `tenant_id` degradam o recall em bases multi-tenant densas.
- **Particionamento por lista (`LIST`) com criação dinâmica de partição por tenant:** rejeitada por exigir DDL em runtime e privilégios elevados incompatíveis com `ADR-023` (`NOSUPERUSER NOBYPASSRLS`).
- **Recriação bloqueante da tabela `chunks` sem `lock_timeout`:** rejeitada por violar o contrato zero-downtime auditado por `scripts/check_sql_migrations_zero_downtime.py`.

## Premissas & Incertezas

- **Premissas verificadas:** 16 partições HASH (`MODULUS 16`) com `FORCE ROW LEVEL SECURITY` em cada partição filha preservam o isolamento multi-tenant exigido por `arkhe-sql-migrate rls-audit`, e `SET LOCAL` dentro da transação evita vazamento de `hnsw.ef_search` entre conexões do pool.
- **Incertezas declaradas:** a distribuição de dados entre tenants pode apresentar assimetria (*skew*) concentrada em poucas partições HASH em cenários com um único tenant muito dominante, exigindo monitoramento de recall e latência por partição em produção.

## Tensões / Paradoxos Aceitos

- **Isolamento multi-tenant com `FORCE RLS` e particionamento fixo vs. simplicidade operacional de DDL:** aceitamos o custo de auditar e manter 16 partições filhas com índices HNSW locais e políticas RLS explícitas para ganhar *partition pruning* determinístico sem exigir privilégios elevados de DDL em runtime (`ADR-023`).

## Critério de Falsificação / Gatilho de Revisão

- **Critério de falsificação:** falha no `rls-audit` em qualquer partição filha, degradação de recall filtrado abaixo da meta mesmo com tuning de `ARKHE_ASK_PGVECTOR_EF_SEARCH`, ou contenção severa em uma partição HASH dominante sob carga real multi-tenant.
- **Gatilho de revisão:** crescimento do volume de `chunks` que exija re-particionamento além de `MODULUS 16`, atualização maior da extensão `pgvector` que altere o comportamento de `iterative_scan`, ou revisão semestral em `2027-06-30`.

## Responsável pela Revisão

- **Equipe responsável:** Storage SQL, Busca Vetorial & `arkhe-ask` (`apps/arkhe-ask` e `storage/sql`), com revisão semestral.

## Consequências

- **Positivas:** partition pruning determinístico em consultas por `tenant_id`, índices HNSW menores por partição com `WITH (m = 16, ef_construction = 128)`, `hnsw.ef_search` configurável em modo *fail-closed* sem vazamento entre conexões do pool e eliminação de índices/colunas redundantes na outbox.
- **Negativas / Riscos:** `arkhe-sql-migrate rls-audit` também audita 16 partições filhas adicionais (`chunks_p00`..`chunks_p15`), todas obrigadas a manter `FORCE ROW LEVEL SECURITY`.
- **Impacto cross-repo:** restrito ao serviço `apps/arkhe-ask` em `rafael-arkhe/arkhe-chain`; sem alteração de contrato protobuf ou ABI cross-repo.

## Validação e Testes Consumidores

- `python3 scripts/check_architecture.py` e `python3 -m unittest scripts/tests/test_check_architecture.py -v`
- `python3 scripts/check_sql_migrations_zero_downtime.py` e `python3 -m unittest scripts/tests/test_sql_migrations_zero_downtime.py -v`
- `cargo test --locked -p arkhe-ask --test hybrid_retrieval` (`test_pgvector_hnsw_ef_search_bound_and_applied`, `test_pgvector_iterative_scan_mode_sql_values` e `pgvector_hnsw_ef_search_and_outbox_schema_cleanup_live`)
- `cargo test --locked -p arkhe-ask --test rls_isolation test_partitioned_chunks_preserves_force_rls_and_tenant_pruning -- --ignored`
- `arkhe-sql-migrate --suite arkhe-ask migrate`, `checksum-verify`, `rls-audit` e `verify-manifest --all-suites`
