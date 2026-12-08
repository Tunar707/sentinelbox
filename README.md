# SentinelBox - Containerized SIEM Lab

A containerized Security Information and Event Management (SIEM) lab built with **Docker Compose**, **Python / Flask**, **PostgreSQL 16**, and **Nginx** (Vilnius University, Kaunas Faculty).

---

## 1. Project Description & SIEM Pipeline

SentinelBox ingests security telemetry from multiple sources, normalizes records into a unified `SecurityEvent` schema, evaluates them with a config-driven detection engine (`api/rules.json`), stores events and alerts in PostgreSQL, and presents an interactive SOC triage console.

**Pipeline:**
1. **Collection:** `log-collector` parses Linux SSH/sudo `auth.log` and Nginx access logs from `./sample-logs:/logs:ro`; `simulator` generates benign baseline traffic; analysts can also run controlled scenarios or replay raw logs (`POST /api/ingest/raw`) from the dashboard.
2. **Authentication & Normalization:** All ingestion endpoints (`POST /api/events`, `POST /api/ingest/raw`) require a valid `X-API-Key` header (`INGESTION_API_KEY`). Validated events are persisted to PostgreSQL.
3. **Config-Driven Detection (`api/rules.json`):** Seven active rules mapped to MITRE ATT&CK evaluate each event with cooldown deduplication, dynamic risk scoring (`0–100`), and linked `evidence_event_ids`:

| Rule ID | Detection Rule | Trigger Logic | Severity | MITRE ATT&CK |
|---|---|---|---|---|
| `SB-R001` | Repeated authentication failures | ≥ 5 `auth_failure` from 1 IP in 5 min | High | `T1110.001` |
| `SB-R002` | Possible path traversal | Plain, backslash, or multi-pass URL-encoded `../` path | Critical | `T1190` |
| `SB-R003` | Privilege-change burst | ≥ 3 `privilege_change` from 1 IP in 10 min | High | `T1548.003` |
| `SB-R004` | Web recon & directory scanning | ≥ 10 distinct HTTP 403/404 paths in 2 min **or** probing `/.env`, `/.git`, `/wp-login.php`, `/admin/config` | Medium | `T1595.003` |
| `SB-R005` | Successful login after brute force | `auth_success` following ≥ 5 `auth_failure` from same IP in 15 min | Critical | `T1078` |
| `SB-R006` | Password spraying | 1 IP failing across ≥ 4 distinct usernames in 10 min | High | `T1110.003` |
| `SB-R007` | Post-compromise privilege escalation | `privilege_change` within 20 min of a compromised `auth_success` (matched by IP or username, including local `127.0.0.1` `sudo`) | Critical | `T1548` |

4. **Triage & Investigation:** Analysts filter alerts/events, inspect chronological linked evidence timelines in a slide-over drawer (`GET /api/alerts/<id>`), and persist triage statuses (`open`, `investigating`, `resolved`, `false_positive`) via `PATCH /api/alerts/<id>`.

---

## 2. Architecture

![SentinelBox architecture](docs/architecture.png)

Editable Mermaid source: [`docs/architecture.mmd`](docs/architecture.mmd).

---

## 3. Services & Custom Images

The stack runs **5 containers** built from **4 custom Dockerfiles** plus the official PostgreSQL 16 Alpine image:

| Service | Image / Build | Role | Hardening | Networks |
|---|---|---|---|---|
| `dashboard` | `sentinelbox-dashboard:final` (`./dashboard/Dockerfile`) | Nginx 1.27 serving the SOC Console UI (`127.0.0.1:8080`) and reverse-proxying `/api/` & `/healthz` | Non-privileged port publish on loopback only; `Cache-Control: no-cache` | `frontend_net` |
| `api` | `sentinelbox-api:final` (`./api/Dockerfile`) | Flask + Gunicorn detection API, `X-API-Key` auth, raw log parser, 7-rule engine, alert triage & evidence lookup | Non-root (`uid 10001`), `read_only`, `tmpfs: /tmp`, `cap_drop: ALL`, `no-new-privileges` | `frontend_net`, `ingestion_net`, `data_net` |
| `simulator` | `sentinelbox-simulator:final` (`./simulator/Dockerfile`) | Publishes benign RFC 5737 baseline telemetry every 60s with `X-API-Key` | Non-root (`uid 10002`), `read_only`, `tmpfs: /tmp`, `cap_drop: ALL`, `no-new-privileges` | `ingestion_net` |
| `log-collector` | `sentinelbox-log-collector:final` (`./log-collector/Dockerfile`) | Polls `./sample-logs:/logs:ro` every 30s (tracking byte offsets in `/tmp`), parses SSH `auth.log` & Nginx logs, ships events with `X-API-Key` | Non-root (`uid 10003`), `read_only`, `tmpfs: /tmp`, `cap_drop: ALL`, `no-new-privileges` | `ingestion_net` |
| `database` | `postgres:16-alpine` (official) | Persists `security_events` and `security_alerts` under non-superuser role `sentinel_app` | Internal network only; no host port published | `data_net` |

---

## 4. Network Configuration & Security Controls

Three segmented Docker bridge networks isolate traffic so `api` is the sole controlled bridge between zones:

| Network | Members | Policy |
|---|---|---|
| `frontend_net` | `dashboard`, `api` | Browser-to-UI traffic proxied by Nginx to `api:5000` |
| `ingestion_net` | `simulator`, `log-collector`, `api` | Ingestion agents posting authenticated events to `api:5000` |
| `data_net` (`internal: true`) | `api`, `database` | Backend-to-PostgreSQL SQL traffic only; no external routing |

**Communication matrix (proven by `scripts/verify-networks.*`):**
- **Allowed:** `dashboard → api`, `simulator → api`, `log-collector → api`, `api → database`.
- **Restricted (blocked TCP/5432):** `dashboard network → database`, `simulator → database`, `log-collector → database`, and `host → database` (port `5432` is never published).
- **Application authentication:** `POST /api/events` and `POST /api/ingest/raw` enforce `X-API-Key` (`401 Unauthorized` without a valid key). In the browser Simulation Lab, analysts enter the key once per browser session (`sessionStorage`); Nginx never injects credentials.

---

## 5. Storage Configuration

| Mount | Type | Container Target | Purpose |
|---|---|---|---|
| `sentinelbox_postgres_data` | Named Docker Volume | `database:/var/lib/postgresql/data` | Persistent PostgreSQL storage independent of container lifecycle |
| `./database/init/01-create-app-role.sh` | Bind mount (`:ro`) | `database:/docker-entrypoint-initdb.d/...` | Creates least-privilege `sentinel_app` role on first DB init |
| `./sample-logs` | Bind mount (`:ro`) | `log-collector:/logs:ro` | Read-only realistic SSH `auth.log` and Nginx access logs |
| `/tmp` | `tmpfs` | `api`, `simulator`, `log-collector` | Ephemeral writable scratch space (including collector byte offsets) under `read_only: true` |

---

## 6. Deployment & Verification

### Prerequisites
- Docker Desktop (Compose v2) or Docker Engine with Compose plugin.
- Port `8080` free on `127.0.0.1`. No local Python, Node.js, or PostgreSQL installation is required.

### Clean Deployment on Any Machine
1. Copy `.env.example` to `.env` and replace all placeholder secrets (`POSTGRES_ADMIN_PASSWORD`, `APP_DB_PASSWORD`, `INGESTION_API_KEY`):
   ```powershell
   # Windows PowerShell
   Copy-Item .env.example .env
   ```
   ```bash
   # macOS / Linux
   cp .env.example .env
   ```
   Never commit or package `.env`.
2. Build and start all 5 services:
   ```bash
   docker compose up -d --build
   docker compose ps
   ```
3. Open [http://127.0.0.1:8080](http://127.0.0.1:8080). To run live scenarios or Raw Log Replay in **Simulation lab**, paste your local `INGESTION_API_KEY` from `.env` into the session-scoped key bar.

### Verification Commands

**1. Validate Compose configuration:**
```bash
docker compose config --quiet
```

**2. Run all 34 unit tests (detection rules, `rules.json`, log parsers, `X-API-Key` auth, alert triage & evidence lookup) inside the API image:**
```powershell
# Windows PowerShell
docker run --rm --entrypoint python -v "${PWD}\api:/work/api:ro" -v "${PWD}\tests:/work/tests:ro" -v "${PWD}\sample-logs:/work/sample-logs:ro" sentinelbox-api:final -m unittest discover -s /work/tests -v
```
```bash
# macOS / Linux
docker run --rm --entrypoint python -v "$PWD/api:/work/api:ro" -v "$PWD/tests:/work/tests:ro" -v "$PWD/sample-logs:/work/sample-logs:ro" sentinelbox-api:final -m unittest discover -s /work/tests -v
```

**3. Verify network segmentation (7 allowed & blocked paths):**
```powershell
# Windows PowerShell
powershell -ExecutionPolicy Bypass -File .\scripts\verify-networks.ps1
```
```bash
# macOS / Linux
sh ./scripts/verify-networks.sh
```

**4. Verify PostgreSQL persistence across database container recreation:**
```powershell
# Windows PowerShell
powershell -ExecutionPolicy Bypass -File .\scripts\verify-persistence.ps1
```
```bash
# macOS / Linux
sh ./scripts/verify-persistence.sh
```

### Safe Teardown (Preserving Data)
```bash
# Stop and remove containers while KEEPING sentinelbox_postgres_data:
docker compose down

# Only use -v if you explicitly want to wipe the database volume:
# docker compose down -v
```
