# Arkhe CRM Bridge — Managed OAuth 2.0 Receipt Receiver

Hardened HTTP service for `POST /v1/receipts` implementing the Salesforce CRM Bridge outbox contract (`../salesforce/docs/OPERATIONS.md`).

## Capabilities
- **OAuth 2.0 `client_credentials`** (`POST /oauth/token`) backed by vault-mounted client credentials (`ARKHE_RECEIPT_VAULT_CREDENTIALS_FILE`) and restricted `receipts:write` scope.
- **Strict Zero-Lead-Field Contract** (`POST /v1/receipts`): accepts ONLY `{schema: 1, events: [{event_id, request_hash, checkpoint_hash, consumed_at}]}`, rejecting any extra/Lead keys with HTTP `400` without logging payload values.
- **Persistent Deduplication**: SQLite WAL (`BEGIN IMMEDIATE`) deduplicates retries by `event_id`, returning `204 No Content` on idempotent replay and `409 Conflict` (with full batch rollback + dead-letter alert) if hashes diverge.
- **Observability & Alerting**: Prometheus metrics at `GET /metrics`, health probes at `/healthz` and `/readyz`, webhook dead-letter notifications (`ARKHE_DEAD_LETTER_WEBHOOK_URL`), and Alertmanager rules in `deploy/prometheus-alerts.yml`.

## Run tests
```bash
pnpm test:crm-receiver
```
