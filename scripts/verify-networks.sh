#!/usr/bin/env sh
# Run from the project root after: docker compose up -d --build
set -eu

pass() { printf '\033[0;32mPASS\033[0m %s\n' "$1"; }
fail() { printf '\033[0;31mFAIL\033[0m %s\n' "$1" >&2; exit 1; }

printf '%s\n' 'SentinelBox network verification (7 checks)'

db_id=$(docker compose ps -q database)
[ -n "$db_id" ] || fail 'Database container is not running'
db_ip=$(docker inspect "$db_id" --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}')
[ -n "$db_ip" ] || fail 'Could not determine database container IP'
docker image inspect sentinelbox-api:final >/dev/null 2>&1 || fail 'sentinelbox-api:final image missing; run docker compose up -d --build first'
docker network inspect sentinelbox_frontend_net >/dev/null 2>&1 || fail 'sentinelbox_frontend_net is missing; start the Compose stack first'

# 1. Dashboard -> API (allowed)
if docker compose exec -T dashboard sh -c 'wget -q -T 3 -O /dev/null http://api:5000/healthz'; then
  pass '[1/7] Dashboard -> API is allowed (HTTP over frontend_net)'
else
  fail 'Dashboard -> API should be allowed'
fi

# 2. Dashboard network -> PostgreSQL (blocked)
if docker run --rm --network sentinelbox_frontend_net --entrypoint python sentinelbox-api:final -c 'import socket,sys; socket.create_connection((sys.argv[1],5432),timeout=2).close()' "$db_ip" >/dev/null 2>&1; then
  fail 'Frontend network unexpectedly established TCP connectivity to PostgreSQL'
else
  pass '[2/7] Dashboard network -> PostgreSQL is blocked (TCP/5432)'
fi

# 3. Simulator -> API (allowed)
if docker compose exec -T simulator python -c 'import urllib.request; urllib.request.urlopen("http://api:5000/healthz", timeout=3)' >/dev/null 2>&1; then
  pass '[3/7] Simulator -> API is allowed (HTTP over ingestion_net)'
else
  fail 'Simulator -> API should be allowed'
fi

# 4. Simulator -> PostgreSQL (blocked)
if docker compose exec -T simulator python -c 'import socket,sys; socket.create_connection((sys.argv[1],5432),timeout=2).close()' "$db_ip" >/dev/null 2>&1; then
  fail 'Simulator unexpectedly established TCP connectivity to PostgreSQL'
else
  pass '[4/7] Simulator -> PostgreSQL is blocked (TCP/5432)'
fi

# 5. Log-collector -> API (allowed)
if docker compose exec -T log-collector python -c 'import urllib.request; urllib.request.urlopen("http://api:5000/healthz", timeout=3)' >/dev/null 2>&1; then
  pass '[5/7] Log-collector -> API is allowed (HTTP over ingestion_net)'
else
  fail 'Log-collector -> API should be allowed'
fi

# 6. Log-collector -> PostgreSQL (blocked)
if docker compose exec -T log-collector python -c 'import socket,sys; socket.create_connection((sys.argv[1],5432),timeout=2).close()' "$db_ip" >/dev/null 2>&1; then
  fail 'Log-collector unexpectedly established TCP connectivity to PostgreSQL'
else
  pass '[6/7] Log-collector -> PostgreSQL is blocked (TCP/5432)'
fi

# 7. API -> PostgreSQL (allowed)
if docker compose exec -T dashboard sh -c 'wget -q -T 3 -O - http://api:5000/healthz | grep -q "database.*connected"'; then
  pass '[7/7] API -> PostgreSQL is allowed (database health check over data_net)'
else
  fail 'API could not confirm its PostgreSQL connection'
fi

printf '\n%s\n' 'All 7 network isolation checks passed.'
printf '%s\n' 'Restricted paths were tested via direct TCP/5432 probes to the PostgreSQL container IP.'
