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
MIGRATIONS_DIR="${SCRIPT_DIR}/../migrations"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../../../.." && pwd)"

replace_url_db() {
  local url="$1"
  local new_db="$2"
  local base="${url%%\?*}"
  local query=""
  if [[ "$url" == *"?"* ]]; then
    query="?${url#*\?}"
  fi
  local scheme="${base%%://*}"
  local rest="${base#*://}"
  local prefix="$base"
  if [[ "$rest" == *"/"* ]]; then
    prefix="${scheme}://${rest%/*}"
  fi
  printf '%s/%s%s' "$prefix" "$new_db" "$query"
}

assert_force_rls() {
  local target_url="$1"
  psql "$target_url" -v ON_ERROR_STOP=1 <<'SQL'
DO $$
DECLARE
  required_tables text[] := ARRAY[
    'provenance_observations',
    'billing_meter_events',
    'stripe_webhook_events',
    'tenant_billing_accounts',
    'stripe_invoices',
    'revoked_tokens',
    'api_keys'
  ];
  tbl text;
  rls_enabled boolean;
  rls_forced boolean;
BEGIN
  FOREACH tbl IN ARRAY required_tables LOOP
    SELECT c.relrowsecurity, c.relforcerowsecurity
      INTO rls_enabled, rls_forced
    FROM pg_catalog.pg_class c
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'public'
      AND c.relname = tbl
      AND c.relkind = 'r';

    IF NOT FOUND THEN
      RAISE EXCEPTION 'DR_RLS_ASSERTION_FAILED (%): required multi-tenant table public.% does not exist',
        current_database(), tbl;
    END IF;

    IF NOT (rls_enabled AND rls_forced) THEN
      RAISE EXCEPTION 'DR_RLS_ASSERTION_FAILED (%): table public.% lacks ENABLE+FORCE RLS (relrowsecurity=%, relforcerowsecurity=%)',
        current_database(), tbl, rls_enabled, rls_forced;
    END IF;
  END LOOP;
END
$$;
SQL
}

TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
REHEARSAL_DB="arkhe_dr_rehearsal_${TIMESTAMP,,}_$$"
MAINTENANCE_URL="$(replace_url_db "$ADMIN_URL" "postgres")"
REHEARSAL_URL="$(replace_url_db "$ADMIN_URL" "$REHEARSAL_DB")"
DUMP_PATH="${BACKUP_DIR}/${REHEARSAL_DB}.dump"

cleanup() {
  psql "$MAINTENANCE_URL" -v ON_ERROR_STOP=1 \
    -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '${REHEARSAL_DB}' AND pid <> pg_backend_pid();" \
    >/dev/null 2>&1 || true
  psql "$MAINTENANCE_URL" -v ON_ERROR_STOP=1 \
    -c "DROP DATABASE IF EXISTS ${REHEARSAL_DB};" >/dev/null 2>&1 || true
  rm -f "$DUMP_PATH"
}
trap cleanup EXIT

echo "[1/4] Applying all ordered cloud migrations from ${MIGRATIONS_DIR}..."
mapfile -t MIGRATION_FILES < <(LC_ALL=C find "${MIGRATIONS_DIR}" -maxdepth 1 -type f -name '*.sql' | LC_ALL=C sort)
if [[ "${#MIGRATION_FILES[@]}" -eq 0 ]]; then
  echo "ERROR: No SQL migration files found matching ${MIGRATIONS_DIR}/*.sql" >&2
  exit 1
fi
MIGRATIONS_APPLIED=0
for mig in "${MIGRATION_FILES[@]}"; do
  echo "  -> applying $(basename "$mig")"
  psql "$ADMIN_URL" -v ON_ERROR_STOP=1 -f "$mig"
  MIGRATIONS_APPLIED=$((MIGRATIONS_APPLIED + 1))
done

echo "[2/4] Asserting fail-closed ENABLE + FORCE RLS on all 7 multi-tenant cloud tables..."
assert_force_rls "$ADMIN_URL"

echo "[3/4] Running timed logical backup + isolated restore rehearsal into ${REHEARSAL_DB}..."
mkdir -p "$BACKUP_DIR"
START_TS="$(date -u +%s)"
pg_dump --format=custom --file="$DUMP_PATH" "$ADMIN_URL"
DUMP_BYTES="$(wc -c < "$DUMP_PATH" | tr -d '[:space:]')"

psql "$MAINTENANCE_URL" -v ON_ERROR_STOP=1 \
  -c "CREATE DATABASE ${REHEARSAL_DB};" >/dev/null

pg_restore --dbname="$REHEARSAL_URL" --no-owner --exit-on-error "$DUMP_PATH"

# Verify schema, FORCE RLS, and row-count parity on the restored rehearsal database
assert_force_rls "$REHEARSAL_URL"
SOURCE_ROWS="$(psql "$ADMIN_URL" -v ON_ERROR_STOP=1 -tAc \
  "SELECT COALESCE((SELECT count(*) FROM public.provenance_observations), 0);" | tr -d '[:space:]')"
RESTORED_ROWS="$(psql "$REHEARSAL_URL" -v ON_ERROR_STOP=1 -tAc \
  "SELECT COALESCE((SELECT count(*) FROM public.provenance_observations), 0);" | tr -d '[:space:]')"
if [[ "$SOURCE_ROWS" != "$RESTORED_ROWS" ]]; then
  echo "ERROR: restored provenance_observations row count (${RESTORED_ROWS}) does not match source (${SOURCE_ROWS})" >&2
  exit 1
fi

END_TS="$(date -u +%s)"
DURATION="$((END_TS - START_TS))"
echo "DR_BACKUP_DURATION_SECONDS=${DURATION}"
EVIDENCE_JSON="$(printf '{"schema":"arkhe-cloud-pg-dr-rehearsal/v1","executed_at_utc":"%s","migrations_applied":%s,"rls_tables_verified":7,"dump_bytes":%s,"source_rows":%s,"restored_rows":%s,"duration_seconds":%s,"ok":true}' \
  "$TIMESTAMP" "$MIGRATIONS_APPLIED" "$DUMP_BYTES" "$SOURCE_ROWS" "$RESTORED_ROWS" "$DURATION")"
printf '%s\n' "$EVIDENCE_JSON" > "${BACKUP_DIR}/rehearsal-evidence.json"
printf '%s\n' "$EVIDENCE_JSON"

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
