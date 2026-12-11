#!/usr/bin/env bash
# Timed PostgreSQL backup and restore rehearsal for packaging/core/deploy/compose.yaml.
# Verifies pg_dump -> isolated pg_restore -> row-count parity on provenance_observations.
set -euo pipefail

PROJECT="arkhe-verify"
PG_USER="arkhe"
PG_DB="arkhe"
COMPOSE_FILE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/compose.yaml"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --project)
      PROJECT="$2"
      shift 2
      ;;
    --user)
      PG_USER="$2"
      shift 2
      ;;
    --db)
      PG_DB="$2"
      shift 2
      ;;
    --compose-file)
      COMPOSE_FILE="$2"
      shift 2
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
REHEARSAL_DB="arkhe_restore_rehearsal_${TIMESTAMP,,}"
DUMP_PATH="/tmp/${REHEARSAL_DB}.dump"
START_EPOCH="$(date -u +%s)"

cleanup() {
  docker compose -p "$PROJECT" -f "$COMPOSE_FILE" exec -T postgres \
    psql -U "$PG_USER" -d postgres -v ON_ERROR_STOP=1 \
    -c "DROP DATABASE IF EXISTS ${REHEARSAL_DB};" >/dev/null 2>&1 || true
  rm -f "$DUMP_PATH"
}
trap cleanup EXIT

# 1. Backup source database
docker compose -p "$PROJECT" -f "$COMPOSE_FILE" exec -T postgres \
  pg_dump -U "$PG_USER" -d "$PG_DB" --format=custom > "$DUMP_PATH"

DUMP_BYTES="$(wc -c < "$DUMP_PATH" | tr -d ' ')"

# 2. Create disposable rehearsal database and restore
docker compose -p "$PROJECT" -f "$COMPOSE_FILE" exec -T postgres \
  psql -U "$PG_USER" -d postgres -v ON_ERROR_STOP=1 \
  -c "CREATE DATABASE ${REHEARSAL_DB};" >/dev/null

docker compose -p "$PROJECT" -f "$COMPOSE_FILE" exec -T postgres \
  pg_restore -U "$PG_USER" -d "$REHEARSAL_DB" --no-owner --exit-on-error < "$DUMP_PATH"

# 3. Verify provenance_observations table row parity
SOURCE_ROWS="$(docker compose -p "$PROJECT" -f "$COMPOSE_FILE" exec -T postgres \
  psql -U "$PG_USER" -d "$PG_DB" -tAc \
  "SELECT COALESCE((SELECT count(*) FROM provenance_observations), 0);" | tr -d '[:space:]')"

RESTORED_ROWS="$(docker compose -p "$PROJECT" -f "$COMPOSE_FILE" exec -T postgres \
  psql -U "$PG_USER" -d "$REHEARSAL_DB" -tAc \
  "SELECT COALESCE((SELECT count(*) FROM provenance_observations), 0);" | tr -d '[:space:]')"

END_EPOCH="$(date -u +%s)"
DURATION="$((END_EPOCH - START_EPOCH))"

OK="false"
if [[ "$SOURCE_ROWS" == "$RESTORED_ROWS" ]]; then
  OK="true"
fi

printf '{"schema":"arkhe-pg-restore-rehearsal/v1","executed_at_utc":"%s","project":"%s","dump_bytes":%s,"source_rows":%s,"restored_rows":%s,"duration_seconds":%s,"ok":%s}\n' \
  "$TIMESTAMP" "$PROJECT" "$DUMP_BYTES" "$SOURCE_ROWS" "$RESTORED_ROWS" "$DURATION" "$OK"

if [[ "$OK" != "true" ]]; then
  echo "FAIL: restored row count ($RESTORED_ROWS) does not match source ($SOURCE_ROWS)" >&2
  exit 1
fi
