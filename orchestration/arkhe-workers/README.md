# `arkhe-workers` — Fila Determinística com Lease, Retry e DLQ (`orchestration/arkhe-workers`)

Implementa a camada `orchestration/arkhe-workers/` prevista em [`design.md`](../../design.md) §3, vinculada à invariante `INV-ARKHE-26` (*Durable Outbox Relay*) e ao item `A07` de [`config/implementation-backlog.json`](../../config/implementation-backlog.json).

## Contrato Operacional

- **Chave idempotente canônica (`INV-ARKHE-26`):** `OperationId = BLAKE3(domain || job_kind || target || request_identity)`.
- **Lease explícito e recuperação de crash:** um worker só renova ou conclui o job detendo o `lease_epoch` ativo; leases expirados permitem reaquisição segura.
- **Dead-Letter Queue (`DLQ`) determinística:** após `max_attempts` (padrão `3`), a falha move o job de forma terminal para `DeadLettered`, sem loop infinito e com `authority: false`.
