# Run from the project root after: docker compose up -d --build
# Example: powershell -ExecutionPolicy Bypass -File .\scripts\verify-persistence.ps1
$ErrorActionPreference = 'Stop'

function Pass([string]$message) { Write-Host "PASS $message" -ForegroundColor Green }
function Fail([string]$message) { Write-Host "FAIL $message" -ForegroundColor Red; exit 1 }

Write-Host 'SentinelBox PostgreSQL persistent storage verification'

# Read INGESTION_API_KEY from .env (or process environment).
$apiKey = $env:INGESTION_API_KEY
if ([string]::IsNullOrWhiteSpace($apiKey) -and (Test-Path '.env')) {
    foreach ($line in Get-Content '.env') {
        if ($line -match '^\s*INGESTION_API_KEY\s*=\s*(.+?)\s*$') {
            $apiKey = $Matches[1].Trim('"').Trim("'")
            break
        }
    }
}
if ([string]::IsNullOrWhiteSpace($apiKey)) {
    Fail 'INGESTION_API_KEY is missing in .env and environment'
}

# Verify database container and named volume exist.
$oldDbIds = docker compose ps -q database
if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace(($oldDbIds -join ''))) {
    Fail 'Database container is not running'
}
$oldDbId = ($oldDbIds | Select-Object -First 1).Trim()
docker volume inspect sentinelbox_postgres_data *> $null
if ($LASTEXITCODE -ne 0) {
    Fail 'Named volume sentinelbox_postgres_data not found'
}
Pass "Named volume sentinelbox_postgres_data is attached (database container $($oldDbId.Substring(0, 12)))"

# 1. Insert unique timestamped marker event via authenticated API endpoint.
$stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$rand = Get-Random -Minimum 1000 -Maximum 9999
$marker = "PERSISTENCE-PROOF-$stamp-$rand"
$payload = @{
    source_ip  = '192.0.2.88'
    event_type = 'auth_success'
    username   = 'persistence-check'
    message    = $marker
    details    = @{ source = 'persistence_test'; marker = $marker }
} | ConvertTo-Json -Depth 4

try {
    $created = Invoke-RestMethod `
        -Method Post `
        -Uri 'http://127.0.0.1:8080/api/events' `
        -Headers @{ 'X-API-Key' = $apiKey; 'Accept' = 'application/json' } `
        -ContentType 'application/json' `
        -Body $payload
} catch {
    Fail "Failed to insert marker event: $($_.Exception.Message)"
}

$eventId = $created.event.id
if (-not $eventId) {
    Fail 'API did not return an event ID for the marker event'
}
Pass "Inserted marker event #$eventId ($marker) via authenticated POST /api/events"

# 2. Recreate ONLY the database container (NEVER down -v).
Write-Host 'Recreating only the database container (preserving sentinelbox_postgres_data)...'
docker compose up -d --force-recreate database
if ($LASTEXITCODE -ne 0) {
    Fail 'Failed to recreate database container'
}

$newDbIds = docker compose ps -q database
$newDbId = ($newDbIds | Select-Object -First 1).Trim()
if ([string]::IsNullOrWhiteSpace($newDbId) -or $newDbId -eq $oldDbId) {
    Fail 'Database container ID did not change after --force-recreate'
}
Pass "Database container recreated ($($oldDbId.Substring(0, 12)) -> $($newDbId.Substring(0, 12)))"

# 3. Wait until both database and api report healthy.
$deadline = (Get-Date).AddSeconds(60)
$ready = $false
while ((Get-Date) -lt $deadline) {
    $dbHealth = docker inspect $newDbId --format '{{.State.Health.Status}}' 2>$null
    if ($dbHealth -eq 'healthy') {
        try {
            $health = Invoke-RestMethod -Uri 'http://127.0.0.1:8080/healthz' -TimeoutSec 3
            if ($health.status -eq 'ok' -and $health.database -eq 'connected') {
                $ready = $true
                break
            }
        } catch {
            # API pool is reconnecting while PostgreSQL completes startup.
        }
    }
    Start-Sleep -Seconds 2
}
if (-not $ready) {
    Fail 'Timed out waiting for database and API to become healthy after recreation'
}
Pass 'Database and API both reported healthy after container recreation'

# 4. Query API and prove the exact marker event survived.
try {
    $lookup = Invoke-RestMethod -Uri "http://127.0.0.1:8080/api/events?ids=$eventId" -TimeoutSec 5
} catch {
    Fail "Failed to query marker event after recreation: $($_.Exception.Message)"
}

$matched = $lookup.events | Where-Object { $_.id -eq $eventId -and $_.message -eq $marker }
if (-not $matched) {
    Fail "Marker event #$eventId ($marker) was NOT found after database container recreation"
}

Pass "Marker event #$eventId ($marker) survived database container recreation!"
Write-Host ''
Write-Host 'Persistence verification succeeded using named volume sentinelbox_postgres_data.'
