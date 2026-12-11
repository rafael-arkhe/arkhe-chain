# Single-Host On-Prem Production Deployment Profile (`packaging/core`)

This profile binds [`compose.yaml`](./compose.yaml) to concrete, verifiable operational acceptance criteria for onboarding an external design partner on a single customer-managed host.

## 1. Scope and Explicit Non-Goals

- **In scope**: Single-host on-prem deployment of `arkhe-provenance-mcp serve` + PostgreSQL 16 on Docker's `internal: true` network (`private`), using customer-managed keys, seats, caller tokens, tenant rosters, file-meter reconciliation, Prometheus alerting, and timed PostgreSQL backup/restore rehearsals.
- **Out of scope** (explicitly excluded from this profile, see [`docs/mercado/oferta.md`](../../../docs/mercado/oferta.md)):
  - Multi-tenant SaaS hosting or public internet edge exposure / public WAF.
  - Regulatory compliance certification, legal/fiduciary custody, or autonomous effect execution.
  - `arkhe-provenance-mcp verify` continues to operate completely offline without `DATABASE_URL`, network access, or private keys (`HOW_TO_AUDIT.md`).
  - `PASS` continues to mean cryptographic Ed25519 signature and SHA-256 hash verification only — never external effect authorization.

---

## 2. Customer-Managed KMS Custody (`--features external-signer`)

Private signing seeds (`arkhe-secret/v1`) **must never** be mounted into `compose.yaml`, stored in `.env`, or passed via environment variables.

1. Build `arkhe-flow` with external signer support enabled:
   ```bash
   cd packaging/core
   cargo build --locked --release -p arkhe-flow --features external-signer
   ```
2. Configure the customer-managed KMS/HSM/PKCS#11 wrapper script or binary implementing the stdin/stdout helper protocol:
   - **Request (stdin)**: `{"schema":"arkhe-signer-request/v1","role":"<flow|storage|anchor|invariant>","preimage_hex":"<hex>"}`
   - **Response (stdout)**: `{"schema":"arkhe-signer-response/v1","signature_hex":"<128-hex-ed25519-sig>"}`
3. Publish only the public key roster in `tenant-rosters.json` / `trust.json` mounted read-only (`:ro`) into `verify`.
4. **Acceptance check**:
   - `cargo test --locked -p arkhe-flow --features external-signer` passes with `0` failures.
   - `grep -R "arkhe-secret/v1\|seed_hex" packaging/core/deploy/` returns zero matches in runtime configs.
   - A receipt signed via the customer's KMS helper verifies as `overall: PASS` against the customer's published `trust.json` (not `fixtures/gate0`).

---

## 3. Secret Rotation Policy and Procedure

| Secret / Artifact | Storage Location | Rotation Cadence | Rotation Procedure |
|---|---|---|---|
| `POSTGRES_PASSWORD` | Untracked `deploy/.env` (`0600`) | Every 90 days or on operator change | 1. Update role password in PostgreSQL (`ALTER ROLE arkhe WITH PASSWORD '...'`). 2. Update `.env`. 3. Restart `verify` (`docker compose up -d --no-deps verify`). 4. Verify `GET /health` returns `postgres: "ready"`. |
| `caller-auth.pub.json` (`CallerToken` signing key) | Customer KMS + mounted `:ro` public key | Every 90 days (tokens expire <= 24h) | 1. Generate new Ed25519 keypair in customer KMS. 2. Replace `caller-auth.pub.json` and restart `verify`. 3. Issue fresh short-lived `CallerToken`s (`issued_at`/`expires_at`). |
| `tenant-rosters.json` | Mounted `:ro` | On key rotation or role change | 1. Update public keys for affected tenant/role. 2. Restart `verify`. 3. Verify `GET /health` reports `tenant_rosters: "enforced"`. |
| `seats.json` | Mounted `:ro` | On seat activation/revocation | 1. Set `"active": false` to revoke or add new seat within `seat_limit`. 2. Validate with `arkhe-platform seats --file seats.json`. 3. Restart `verify`. |

---

## 4. Prometheus Alerting Thresholds

Alerting rules are defined in [`prometheus-alerts.yaml`](./prometheus-alerts.yaml). Operators must load this rule file into their internal Prometheus / Alertmanager instance and verify alert firing before production onboarding.

| Alert | Threshold / Condition | Duration (`for`) | Severity |
|---|---|---|---|
| `ArkheVerifyDown` | `up{job="arkhe-verify"} == 0` | `1m` | `critical` |
| `ArkheVerifyHealthCheckFailed` | `probe_success{job="arkhe-verify-health"} == 0` | `1m` | `critical` |
| `ArkheVerifyHighErrorRate` | HTTP 5xx ratio `> 1%` over `5m` | `5m` | `warning` |
| `ArkhePostgresDown` | `pg_up{job="arkhe-postgres"} == 0` | `1m` | `critical` |
| `ArkhePostgresHighConnections` | Active connections `> 80%` of `max_connections` | `5m` | `warning` |
| `ArkheReconcileDriftDetected` | `arkhe_reconcile_ok == 0` (meter vs DB drift) | `15m` | `critical` |

**Acceptance check**: Trigger a synthetic alert test (e.g., stopping `verify` in a staging compose stack or evaluating `promtool check rules prometheus-alerts.yaml`) and record the alert firing timestamp in the sign-off table below.

---

## 5. PostgreSQL Backup and Restore Rehearsal

- **Target RPO**: `<= 24 hours` (daily automated `pg_dump --format=custom` off-host encrypted copy) + continuous `events.jsonl` meter volume backup.
- **Target RTO**: `<= 15 minutes` on a single host.
- **Rehearsal script**: [`pg-backup-restore-rehearsal.sh`](./pg-backup-restore-rehearsal.sh)
  ```bash
  cd packaging/core/deploy
  ./pg-backup-restore-rehearsal.sh --project arkhe-prod
  ```
- The script performs:
  1. Timed `pg_dump --format=custom` of the live `arkhe` database.
  2. Creates an isolated temporary database (`arkhe_restore_rehearsal_<ts>`).
  3. Runs `pg_restore --no-owner --exit-on-error` into the temporary database.
  4. Compares `provenance_observations` row count between source and restored databases.
  5. Drops the temporary database and emits a JSON rehearsal report (`duration_seconds`, `source_rows`, `restored_rows`, `ok`).

---

## 6. Pre-Onboarding Operational Sign-Off Ledger

Do not mark items as signed off until executed on the target on-prem host (repository rule: never claim unmeasured results).

| Gate | Required Evidence | Status | Executed At (UTC) | Operator / Reviewer |
|---|---|---|---|---|
| CI PostgreSQL tests (`0` skips) | Green `ci.yml` run executing `preview_postgres`, `memo_postgres`, and `postgres_regenerate` | Pending CI run on target commit | | |
| KMS custody (`external-signer`) | Customer KMS helper signs receipt; `trust.json` verifies `PASS`; zero private seeds in `deploy/` | Pending target host rehearsal | | |
| Secret rotation dry-run | `.env` `POSTGRES_PASSWORD` + `CallerToken` rotation verified against `GET /health` | Pending target host rehearsal | | |
| Prometheus alert firing | `prometheus-alerts.yaml` loaded and test alert fired to internal receiver | Pending target host rehearsal | | |
| PostgreSQL restore rehearsal | `pg-backup-restore-rehearsal.sh` JSON output with `ok: true` and `duration_seconds <= 900` | Pending target host rehearsal | | |
| Meter/DB reconciliation | `arkhe-platform reconcile` exits `0` (`ok: true`) before issuing commercial invoice | Pending partner billing close | | |
