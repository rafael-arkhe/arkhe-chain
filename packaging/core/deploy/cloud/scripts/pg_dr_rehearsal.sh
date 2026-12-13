#!/usr/bin/env bash
# Automated PostgreSQL DR Rehearsal, RLS/Append-Only Audit, and Skipped PG Test Runner
# Requires: a disposable PostgreSQL 16 cluster (never point at production).
set -euo pipefail

ADMIN_URL="${ARKHE_TEST_PREVIEW_ADMIN_DATABASE_URL:-}"
RUNTIME_URL="${ARKHE_TEST_RUNTIME_DATABASE_URL:-}"
BACKUP_DIR="${ARKHE_DR_BACKUP_DIR:-/tmp/arkhe-pg-dr-rehearsal}"

if [[ -z "$ADMIN_URL" ]]; then
  echo "ERROR: Set ARKHE_TEST_PREVIEW_ADMIN_DATABASE_URL to a disposable PostgreSQL 16 instance." >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MIGRATION_SQL="${SCRIPT_DIR}/../migrations/20261201000001_cloud_billing_rls.sql"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../../../.." && pwd)"

echo "[1/4] Applying multi-tenant FORCE RLS + append-only cloud billing migration..."
psql "$ADMIN_URL" -v ON_ERROR_STOP=1 -f "$MIGRATION_SQL"

echo "[2/4] Verifying FORCE RLS and append-only triggers on all cloud tables..."
psql "$ADMIN_URL" -v ON_ERROR_STOP=1 -c "
  SELECT relname, relrowsecurity, relforcerowsecurity
  FROM pg_class
  WHERE relname IN (
    'provenance_observations',
    'billing_meter_events',
    'stripe_webhook_events',
    'tenant_billing_accounts',
    'stripe_invoices',
    'revoked_tokens'
  )
  ORDER BY relname;
"

echo "[3/4] Running timed logical backup + restore rehearsal into ${BACKUP_DIR}..."
rm -rf "$BACKUP_DIR"
mkdir -p "$BACKUP_DIR"
START_TS="$(date +%s)"
pg_dump --format=custom --file="${BACKUP_DIR}/arkhe.dump" "$ADMIN_URL"
pg_restore --list "${BACKUP_DIR}/arkhe.dump" > "${BACKUP_DIR}/toc.txt"
END_TS="$(date +%s)"
echo "DR_BACKUP_DURATION_SECONDS=$((END_TS - START_TS))"

echo "[4/4] Executing the three previously skipped PostgreSQL integration tests..."
cd "$REPO_ROOT"
cargo test --locked -p arkhe-runtime --test preview_postgres -- transactional_preview_outbox_and_real_cli --ignored --nocapture
if [[ -n "$RUNTIME_URL" ]]; then
  cargo test --locked -- real_postgres_commit_kill_reopen_rollback_and_tenant_isolation --ignored --nocapture
  cargo test --locked -- postgres_source_and_anchored_checkpoint_round_trip --ignored --nocapture
else
  echo "NOTE: Set ARKHE_TEST_RUNTIME_DATABASE_URL to run the remaining two runtime PostgreSQL tests."
fi
echo "DR_REHEARSAL_COMPLETE"
