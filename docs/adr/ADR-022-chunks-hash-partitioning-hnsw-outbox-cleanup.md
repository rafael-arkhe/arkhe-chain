# ADR-022: particionamento HASH de `chunks`, tuning HNSW e limpeza zero-downtime da outbox

Data: 20/12/2026. Estado: aceito e em execução em `apps/arkhe-ask`.

## Contexto

A auditoria das migrações de `apps/arkhe-ask` (`002`, `003`, `008` e `009`) e do provedor `PgVectorStore` (`apps/arkhe-ask/src/providers/pgvector.rs`) identificou três problemas estruturais de desempenho, manutenção e previsibilidade de recall:

1. **Redundância e colunas órfãs em `ask_verified_outbox`:**
   - Existem três índices parciais sobrepostos com predicado `WHERE published_at IS NULL`: `ask_verified_pending_idx` (migração `003`), `ask_verified_outbox_claimable_idx` (migração `008`) e `ask_verified_claimable_idx` (migração `009`).
   - As colunas `lease_expires_at` e `lease_owner` (migração `008`) têm zero referências em `apps/arkhe-ask/src/`, tendo sido substituídas por `claimed_until` e `claim_token` (migração `009`).
2. **Tuning HNSW não configurável e parâmetros implícitos:**
   - `PgVectorStore::retrieve()` aplicava `SET LOCAL hnsw.iterative_scan = relaxed_order` sem definir `hnsw.ef_search`, dependendo do default global da extensão pgvector.
   - O índice HNSW global em `chunks` era criado sem parâmetros explícitos `WITH (m = 16, ef_construction = 128)`.
3. **Ausência de particionamento multi-tenant em `chunks`:**
   - A tabela `chunks` usava um único índice HNSW global para todos os tenants, aumentando a contenção de escrita e degradando o recall filtrado em bases multi-tenant.

## Decisão

### 1. Limpeza imediata (*delete first, then add*)

Antes de introduzir o particionamento, aplicam-se migrações zero-downtime com `SET lock_timeout = '2s'`:

- Remoção concorrente (`DROP INDEX CONCURRENTLY IF EXISTS`) dos dois índices parciais redundantes `ask_verified_pending_idx` e `ask_verified_outbox_claimable_idx`, preservando `ask_verified_claimable_idx`.
- Revogação de `UPDATE (lease_expires_at, lease_owner)` da role `arkhe_ask_relay` e remoção das colunas mortas `lease_expires_at` e `lease_owner` em `ask_verified_outbox`.

### 2. Tuning HNSW configurável e parâmetros explícitos

- Expor `PgVectorSearchConfig { ef_search: u32, iterative_scan: IterativeScanMode }` em `apps/arkhe-ask/src/providers/pgvector.rs`.
- Carregar `ARKHE_PGVECTOR_HNSW_EF_SEARCH` com valor padrão `64` e faixa validada `16..=512` (fail-closed para valores fora da faixa ou inválidos).
- Aplicar `SET LOCAL hnsw.iterative_scan = ...` e `SET LOCAL hnsw.ef_search = ...` dentro da transação de consulta em `PgVectorStore::retrieve()`, garantindo isolamento de sessão no pool de conexões.
- Padronizar criação e recriação de índices HNSW em `chunks` e suas partições com `WITH (m = 16, ef_construction = 128)`.

### 3. Particionamento HASH por `tenant_id` preservando `FORCE RLS`

Adotar estratégia *expand-and-contract* para migrar `chunks` para tabela particionada:

- **Expand:** criar `chunks_p PARTITION BY HASH (tenant_id)` com 16 partições iniciais (`chunks_p00` a `chunks_p15`, `MODULUS 16, REMAINDER 0..15`), mantendo `tenant_id TEXT` compatível com linhas legadas `NULL` e restrição `chunks_tenant_required` (`NOT VALID`), índice único `(tenant_id, id)` e índices HNSW locais por partição com `WITH (m = 16, ef_construction = 128)`.
- **Segurança RLS em profundidade:** ativar `ENABLE ROW LEVEL SECURITY`, `FORCE ROW LEVEL SECURITY`, política `tenant_isolation_chunks` (`tenant_id = ask_assert_tenant()`) e `REVOKE ALL ... FROM PUBLIC` tanto na tabela pai quanto em todas as 16 partições filhas, satisfazendo o scanner de catálogo deny-by-default (`arkhe-sql-migrate rls-audit` e `rls_isolation.rs`).
- **Backfill em lotes e swap atômico:** copiar registros de `chunks` para `chunks_p` em lotes ordenados por `ctid` (1000 linhas por lote), realizar cópia final de delta sob `SET LOCAL lock_timeout = '2s'`, validar contagem de registros, efetuar swap atômico (`chunks_p` -> `chunks`), descartar a tabela legada não particionada e preservar os nomes canônicos de índice `chunks_tenant_id_id_idx` e `chunks_embedding_idx`.

## Invariantes de aceite

- `EXPLAIN` de consultas com `WHERE tenant_id = ...` realiza *partition pruning* para exatamente 1 partição.
- Isolamento cross-tenant e falha fechada sem `app.tenant_id` permanecem ativos sob `FORCE ROW LEVEL SECURITY` em `chunks` e em todas as partições filhas.
- `ARKHE_PGVECTOR_HNSW_EF_SEARCH` fora de `16..=512` falha fechada na inicialização/configuração; valores válidos são aplicados via `SET LOCAL hnsw.ef_search` sem vazamento entre conexões do pool.
- `ask_verified_outbox` mantém exatamente 1 índice parcial claimable (`ask_verified_claimable_idx`) e nenhuma coluna órfã da migração `008`.
