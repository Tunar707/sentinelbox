#!/usr/bin/env sh
# Run from the project root after: docker compose up -d --build
set -eu

pass() { printf '\033[0;32mPASS\033[0m %s\n' "$1"; }
fail() { printf '\033[0;31mFAIL\033[0m %s\n' "$1" >&2; exit 1; }

printf '%s\n' 'SentinelBox PostgreSQL persistent storage verification'

api_key="${INGESTION_API_KEY:-}"
if [ -z "$api_key" ] && [ -f .env ]; then
  api_key=$(grep -E '^[[:space:]]*INGESTION_API_KEY=' .env | head -n 1 | cut -d '=' -f 2- | tr -d '\r"'"'")
fi
[ -n "$api_key" ] || fail 'INGESTION_API_KEY is missing in .env and environment'

old_db_id=$(docker compose ps -q database)
[ -n "$old_db_id" ] || fail 'Database container is not running'
docker volume inspect sentinelbox_postgres_data >/dev/null 2>&1 || fail 'Named volume sentinelbox_postgres_data not found'
pass "Named volume sentinelbox_postgres_data is attached (database container $(printf '%.12s' "$old_db_id"))"

marker="PERSISTENCE-PROOF-$(date -u +%Y%m%dT%H%M%SZ)-$$"
payload=$(printf '{"source_ip":"192.0.2.88","event_type":"auth_success","username":"persistence-check","message":"%s","details":{"source":"persistence_test","marker":"%s"}}' "$marker" "$marker")

http_body=$(curl -sS -w '\n%{http_code}' -X POST 'http://127.0.0.1:8080/api/events' \
  -H 'Content-Type: application/json' \
  -H "X-API-Key: $api_key" \
  -d "$payload")
http_code=$(printf '%s\n' "$http_body" | tail -n 1)
[ "$http_code" = "201" ] || fail "Expected HTTP 201 when inserting marker event, got $http_code"
pass "Inserted marker event ($marker) via authenticated POST /api/events"

printf '%s\n' 'Recreating only the database container (preserving sentinelbox_postgres_data)...'
docker compose up -d --force-recreate database >/dev/null
new_db_id=$(docker compose ps -q database)
[ -n "$new_db_id" ] && [ "$new_db_id" != "$old_db_id" ] || fail 'Database container ID did not change after --force-recreate'
pass "Database container recreated ($(printf '%.12s' "$old_db_id") -> $(printf '%.12s' "$new_db_id"))"

ready=0
i=0
while [ "$i" -lt 30 ]; do
  db_health=$(docker inspect "$new_db_id" --format '{{.State.Health.Status}}' 2>/dev/null || true)
  if [ "$db_health" = "healthy" ]; then
    if curl -sf 'http://127.0.0.1:8080/healthz' | grep -q '"database".*"connected"'; then
      ready=1
      break
    fi
  fi
  i=$((i + 1))
  sleep 2
done
[ "$ready" = "1" ] || fail 'Timed out waiting for database and API to become healthy'
pass 'Database and API both reported healthy after container recreation'

if curl -sf "http://127.0.0.1:8080/api/events?q=$marker" | grep -q "$marker"; then
  pass "Marker event ($marker) survived database container recreation!"
else
  fail "Marker event ($marker) was NOT found after database container recreation"
fi

printf '\n%s\n' 'Persistence verification succeeded using named volume sentinelbox_postgres_data.'
