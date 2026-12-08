# Run from the project root after: docker compose up -d --build
# Example: powershell -ExecutionPolicy Bypass -File .\scripts\verify-networks.ps1
$ErrorActionPreference = 'Stop'

function Pass([string]$message) { Write-Host "PASS $message" -ForegroundColor Green }
function Fail([string]$message) { Write-Host "FAIL $message" -ForegroundColor Red; exit 1 }

Write-Host 'SentinelBox network verification (7 checks)'

# Resolve the database's private IP. Negative tests use this IP so they test
# TCP reachability, not whether Docker's embedded DNS resolves a service name.
$dbId = docker compose ps -q database
if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace(($dbId -join ''))) {
    Fail 'Database container is not running'
}
$dbIp = docker inspect ($dbId | Select-Object -First 1) --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}'
if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($dbIp)) {
    Fail 'Could not determine database container IP'
}

# Check prerequisites.
docker image inspect sentinelbox-api:final *> $null
if ($LASTEXITCODE -ne 0) { Fail 'sentinelbox-api:final image is missing; run docker compose up -d --build first' }
docker network inspect sentinelbox_frontend_net *> $null
if ($LASTEXITCODE -ne 0) { Fail 'sentinelbox_frontend_net is missing; start the Compose stack first' }

# Feed Python source through stdin to avoid PowerShell quote rewriting.
$tcpProbeCode = @'
import socket
import sys

host = sys.argv[1]
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.settimeout(3)
try:
    sock.connect((host, 5432))
except OSError:
    print("BLOCKED")
else:
    print("CONNECTED")
finally:
    sock.close()
'@

$apiHealthCode = @'
import urllib.request

with urllib.request.urlopen("http://api:5000/healthz", timeout=3) as response:
    if response.status != 200:
        raise SystemExit("Unexpected API status: " + str(response.status))
print("HEALTHY")
'@

# 1. Dashboard -> API (allowed over frontend_net)
docker compose exec -T dashboard sh -c 'wget -q -T 3 -O /dev/null http://api:5000/healthz'
if ($LASTEXITCODE -eq 0) { Pass '[1/7] Dashboard -> API is allowed (HTTP over frontend_net)' }
else { Fail 'Dashboard -> API should be allowed' }

# 2. Dashboard network -> database (blocked TCP/5432)
$frontendProbe = $tcpProbeCode | docker run --rm -i --network sentinelbox_frontend_net --entrypoint python sentinelbox-api:final - $dbIp
if ($LASTEXITCODE -ne 0) { Fail 'Could not run the frontend TCP connectivity probe' }
if (($frontendProbe -join "`n") -match 'CONNECTED') { Fail 'Frontend network unexpectedly established TCP connectivity to PostgreSQL' }
elseif (($frontendProbe -join "`n") -match 'BLOCKED') { Pass '[2/7] Dashboard network -> PostgreSQL is blocked (TCP/5432)' }
else { Fail "Unexpected frontend probe output: $frontendProbe" }

# 3. Simulator -> API (allowed over ingestion_net)
$simulatorHealth = $apiHealthCode | docker compose exec -T simulator python -
if ($LASTEXITCODE -eq 0 -and (($simulatorHealth -join "`n") -match 'HEALTHY')) {
    Pass '[3/7] Simulator -> API is allowed (HTTP over ingestion_net)'
} else {
    Fail 'Simulator -> API should be allowed; inspect with: docker compose logs --tail=80 simulator api'
}

# 4. Simulator -> database (blocked TCP/5432)
$simulatorProbe = $tcpProbeCode | docker compose exec -T simulator python - $dbIp
if ($LASTEXITCODE -ne 0) { Fail 'Could not run the simulator TCP connectivity probe' }
if (($simulatorProbe -join "`n") -match 'CONNECTED') { Fail 'Simulator unexpectedly established TCP connectivity to PostgreSQL' }
elseif (($simulatorProbe -join "`n") -match 'BLOCKED') { Pass '[4/7] Simulator -> PostgreSQL is blocked (TCP/5432)' }
else { Fail "Unexpected simulator probe output: $simulatorProbe" }

# 5. Log-collector -> API (allowed over ingestion_net)
$collectorHealth = $apiHealthCode | docker compose exec -T log-collector python -
if ($LASTEXITCODE -eq 0 -and (($collectorHealth -join "`n") -match 'HEALTHY')) {
    Pass '[5/7] Log-collector -> API is allowed (HTTP over ingestion_net)'
} else {
    Fail 'Log-collector -> API should be allowed; inspect with: docker compose logs --tail=80 log-collector api'
}

# 6. Log-collector -> database (blocked TCP/5432)
$collectorProbe = $tcpProbeCode | docker compose exec -T log-collector python - $dbIp
if ($LASTEXITCODE -ne 0) { Fail 'Could not run the log-collector TCP connectivity probe' }
if (($collectorProbe -join "`n") -match 'CONNECTED') { Fail 'Log-collector unexpectedly established TCP connectivity to PostgreSQL' }
elseif (($collectorProbe -join "`n") -match 'BLOCKED') { Pass '[6/7] Log-collector -> PostgreSQL is blocked (TCP/5432)' }
else { Fail "Unexpected log-collector probe output: $collectorProbe" }

# 7. API -> database (allowed over internal data_net)
$apiDatabaseHealth = docker compose exec -T dashboard sh -c 'wget -q -T 3 -O - http://api:5000/healthz'
if ($LASTEXITCODE -eq 0 -and (($apiDatabaseHealth -join "`n") -match 'database.*connected')) {
    Pass '[7/7] API -> PostgreSQL is allowed (database health check over data_net)'
} else {
    Fail 'API could not confirm its PostgreSQL connection; inspect: docker compose logs --tail=80 api database'
}

Write-Host ''
Write-Host 'All 7 network isolation checks passed.'
Write-Host 'Restricted paths were tested via direct TCP/5432 probes to the PostgreSQL container IP.'
