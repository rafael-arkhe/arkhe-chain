# Arkhe CRM Bridge — Receptor Gerenciado de Recibos OAuth 2.0

Serviço HTTP endurecido para `POST /v1/receipts` implementando o contrato outbox do Salesforce CRM Bridge (`../salesforce/docs/OPERATIONS.md`).

## Capacidades
- **OAuth 2.0 `client_credentials`** (`POST /oauth/token`) apoiado por credenciais de cliente montadas via vault (`ARKHE_RECEIPT_VAULT_CREDENTIALS_FILE`) e escopo restrito `receipts:write`.
- **Contrato Estrito Zero-Lead-Field** (`POST /v1/receipts`): aceita APENAS `{schema: 1, events: [{event_id, request_hash, checkpoint_hash, consumed_at}]}`, rejeitando qualquer chave extra ou de Lead com HTTP `400` sem registrar valores de payload em log.
- **Deduplicação Persistente**: SQLite WAL (`BEGIN IMMEDIATE`) deduplica retentativas por `event_id`, retornando `204 No Content` em replay idempotente e `409 Conflict` (com rollback completo do lote + alerta dead-letter) se os hashes divergirem.
- **Observabilidade e Alertas**: métricas Prometheus em `GET /metrics`, sondas de saúde em `/healthz` e `/readyz`, notificações webhook dead-letter (`ARKHE_DEAD_LETTER_WEBHOOK_URL`) e regras Alertmanager em `deploy/prometheus-alerts.yml`.

## Executar testes
```bash
pnpm test:crm-receiver
```
