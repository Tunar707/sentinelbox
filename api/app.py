import hmac
import ipaddress
import os
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote_plus

from flask import Flask, jsonify, request
from sqlalchemy import create_engine, func, or_, select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import sessionmaker

from detection import evaluate_event, get_rules_catalog, load_rules_config
from log_parser import parse_log_lines
from models import Base, SecurityAlert, SecurityEvent, classify_event_source, ensure_schema

ALLOWED_EVENT_TYPES = {"auth_success", "auth_failure", "web_request", "privilege_change"}
ALLOWED_ALERT_STATUSES = ("open", "investigating", "resolved", "false_positive")
ALLOWED_SEVERITIES = ("critical", "high", "medium", "low")
MAX_RAW_LOG_LINES = 500


def build_database_url() -> str:
    if os.getenv("DATABASE_URL"):
        return os.environ["DATABASE_URL"]
    password = quote_plus(os.environ["DB_PASSWORD"])
    user = quote_plus(os.getenv("DB_USER", "sentinel_app"))
    host = os.getenv("DB_HOST", "database")
    port = os.getenv("DB_PORT", "5432")
    name = quote_plus(os.getenv("DB_NAME", "sentinelbox"))
    return f"postgresql+psycopg://{user}:{password}@{host}:{port}/{name}"


def connect_with_retry(database_url: str):
    engine_kwargs = {"pool_pre_ping": True}
    if not database_url.startswith("sqlite"):
        engine_kwargs.update({"pool_size": 5, "max_overflow": 5})
    engine = create_engine(database_url, **engine_kwargs)
    last_error = None
    attempts = 1 if database_url.startswith("sqlite") else 15
    for attempt in range(1, attempts + 1):
        try:
            with engine.connect() as connection:
                connection.execute(text("SELECT 1"))
            ensure_schema(engine)
            return engine
        except Exception as exc:  # Startup retry while PostgreSQL becomes ready.
            last_error = exc
            print(f"Database connection attempt {attempt}/{attempts} failed: {exc}", flush=True)
            if attempt < attempts:
                time.sleep(2)
    raise RuntimeError(f"Could not connect to database: {last_error}")


def _parse_optional_timestamp(raw_value) -> datetime | None:
    if raw_value is None or raw_value == "":
        return None
    if not isinstance(raw_value, str):
        raise ValueError("created_at must be an ISO-8601 string")
    parsed = datetime.fromisoformat(raw_value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _validate_event_payload(payload: dict) -> tuple[dict | None, str | None]:
    source_ip = str(payload.get("source_ip", "")).strip()
    event_type = str(payload.get("event_type", "")).strip()
    if not source_ip or not event_type:
        return None, "source_ip and event_type are required"
    try:
        source_ip = str(ipaddress.ip_address(source_ip))
    except ValueError:
        return None, "source_ip must be a valid IPv4 or IPv6 address"
    if event_type not in ALLOWED_EVENT_TYPES:
        return None, f"event_type must be one of: {', '.join(sorted(ALLOWED_EVENT_TYPES))}"

    try:
        created_at = _parse_optional_timestamp(payload.get("created_at"))
    except ValueError as exc:
        return None, str(exc)

    request_path = payload.get("request_path")
    username = payload.get("username")
    message = str(payload.get("message", f"{event_type} event received"))[:1000]
    details = payload.get("details", {})
    if request_path is not None:
        request_path = str(request_path)[:2000]
    if username is not None:
        username = str(username)[:120]
    if not isinstance(details, dict):
        return None, "details must be a JSON object"

    normalized = {
        "source_ip": source_ip,
        "event_type": event_type,
        "username": username,
        "request_path": request_path,
        "message": message,
        "details": details,
    }
    if created_at is not None:
        normalized["created_at"] = created_at
    return normalized, None


def create_app(
    database_url: str | None = None,
    rules_config_path: str | Path | None = None,
    ingestion_api_key: str | None = None,
) -> Flask:
    app = Flask(__name__)
    engine = connect_with_retry(database_url or build_database_url())
    SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)
    expected_api_key = (
        ingestion_api_key.strip()
        if ingestion_api_key is not None
        else os.getenv("INGESTION_API_KEY", "").strip()
    )

    app.config["ENGINE"] = engine
    app.config["SESSION_LOCAL"] = SessionLocal
    app.config["RULES_CONFIG_PATH"] = rules_config_path
    app.config["INGESTION_API_KEY"] = expected_api_key

    def require_ingestion_key():
        provided = request.headers.get("X-API-Key", "").strip()
        if not expected_api_key or not provided or not hmac.compare_digest(provided, expected_api_key):
            return jsonify({"error": "Unauthorized: valid X-API-Key header is required"}), 401
        return None

    @app.get("/healthz")
    def healthz():
        try:
            with engine.connect() as connection:
                connection.execute(text("SELECT 1"))
            return jsonify({"status": "ok", "database": "connected"}), 200
        except SQLAlchemyError:
            return jsonify({"status": "degraded", "database": "unavailable"}), 503

    @app.get("/api/rules")
    def get_rules():
        rules = get_rules_catalog(rules_config_path)
        active_count = sum(1 for rule in rules if rule.get("enabled", True))
        return jsonify({"rules": rules, "active_count": active_count, "total_count": len(rules)})

    @app.get("/api/summary")
    def summary():
        with SessionLocal() as session:
            now = datetime.now(timezone.utc)
            since = now - timedelta(hours=24)
            total_events = session.scalar(select(func.count(SecurityEvent.id))) or 0
            events_24h = session.scalar(
                select(func.count(SecurityEvent.id)).where(SecurityEvent.created_at >= since)
            ) or 0

            status_rows = session.execute(
                select(SecurityAlert.status, func.count(SecurityAlert.id)).group_by(SecurityAlert.status)
            ).all()
            alerts_by_status = {status: 0 for status in ALLOWED_ALERT_STATUSES}
            for status_name, count in status_rows:
                alerts_by_status[str(status_name)] = int(count)

            severity_rows = session.execute(
                select(SecurityAlert.severity, func.count(SecurityAlert.id)).group_by(
                    SecurityAlert.severity
                )
            ).all()
            alerts_by_severity = {sev: 0 for sev in ALLOWED_SEVERITIES}
            for sev_name, count in severity_rows:
                alerts_by_severity[str(sev_name).lower()] = int(count)

            high_critical_open = session.scalar(
                select(func.count(SecurityAlert.id)).where(
                    SecurityAlert.status.in_(["open", "investigating"]),
                    SecurityAlert.severity.in_(["high", "critical"]),
                )
            ) or 0
            high_critical_24h = session.scalar(
                select(func.count(SecurityAlert.id)).where(
                    SecurityAlert.status == "open",
                    SecurityAlert.severity.in_(["high", "critical"]),
                    SecurityAlert.created_at >= since,
                )
            ) or 0

            detail_rows = session.scalars(select(SecurityEvent.details)).all()
            source_counter = Counter(classify_event_source(details) for details in detail_rows)
            events_by_source = dict(source_counter.most_common())

        rules = get_rules_catalog(rules_config_path)
        total_alerts = sum(alerts_by_status.values())
        return jsonify(
            {
                "total_events": total_events,
                "total_alerts": total_alerts,
                "open_alerts": alerts_by_status.get("open", 0),
                "investigating_alerts": alerts_by_status.get("investigating", 0),
                "resolved_alerts": alerts_by_status.get("resolved", 0),
                "false_positive_alerts": alerts_by_status.get("false_positive", 0),
                "high_critical_open": high_critical_open,
                "high_critical_alerts_24h": high_critical_24h,
                "events_last_24h": events_24h,
                "active_rules": sum(1 for rule in rules if rule.get("enabled", True)),
                "alerts_by_status": alerts_by_status,
                "alerts_by_severity": alerts_by_severity,
                "events_by_source": events_by_source,
                "ingestion_sources_count": len(events_by_source),
                "updated_at": now.isoformat(),
            }
        )

    @app.get("/api/events")
    def get_events():
        ids_param = request.args.get("ids", "").strip()
        if ids_param:
            try:
                id_list = [int(item.strip()) for item in ids_param.split(",") if item.strip()]
            except ValueError:
                return jsonify({"error": "ids must be a comma-separated list of integers"}), 400
            if not id_list:
                return jsonify({"events": []})
            with SessionLocal() as session:
                rows = session.scalars(
                    select(SecurityEvent)
                    .where(SecurityEvent.id.in_(id_list[:100]))
                    .order_by(SecurityEvent.created_at.asc(), SecurityEvent.id.asc())
                ).all()
                return jsonify({"events": [row.to_dict() for row in rows]})

        try:
            limit = max(1, min(int(request.args.get("limit", "50")), 200))
        except ValueError:
            return jsonify({"error": "limit must be an integer"}), 400

        event_type = request.args.get("event_type", "").strip().lower()
        source_filter = request.args.get("source", "").strip().lower()
        q = request.args.get("q", "").strip()

        stmt = select(SecurityEvent)
        if event_type and event_type != "all":
            if event_type not in ALLOWED_EVENT_TYPES:
                return jsonify({"error": f"Invalid event_type: {event_type}"}), 400
            stmt = stmt.where(SecurityEvent.event_type == event_type)

        if q:
            pattern = f"%{q}%"
            stmt = stmt.where(
                or_(
                    SecurityEvent.source_ip.ilike(pattern),
                    SecurityEvent.username.ilike(pattern),
                    SecurityEvent.request_path.ilike(pattern),
                    SecurityEvent.message.ilike(pattern),
                    SecurityEvent.event_type.ilike(pattern),
                )
            )

        stmt = stmt.order_by(SecurityEvent.created_at.desc(), SecurityEvent.id.desc())

        with SessionLocal() as session:
            if source_filter and source_filter != "all":
                matched = []
                for row in session.scalars(stmt).yield_per(500):
                    if classify_event_source(row.details).lower() == source_filter:
                        matched.append(row.to_dict())
                        if len(matched) >= limit:
                            break
                return jsonify({"events": matched})

            rows = session.scalars(stmt.limit(limit)).all()
            return jsonify({"events": [row.to_dict() for row in rows]})

    @app.get("/api/alerts")
    def get_alerts():
        try:
            limit = max(1, min(int(request.args.get("limit", "50")), 200))
        except ValueError:
            return jsonify({"error": "limit must be an integer"}), 400

        severity = request.args.get("severity", "").strip().lower()
        status = request.args.get("status", "").strip().lower()
        q = request.args.get("q", "").strip()

        stmt = select(SecurityAlert)
        if severity and severity != "all":
            if severity not in ALLOWED_SEVERITIES:
                return jsonify({"error": f"Invalid severity: {severity}"}), 400
            stmt = stmt.where(SecurityAlert.severity == severity)

        if status and status != "all":
            if status not in ALLOWED_ALERT_STATUSES:
                return jsonify({"error": f"Invalid status: {status}"}), 400
            stmt = stmt.where(SecurityAlert.status == status)

        if q:
            pattern = f"%{q}%"
            stmt = stmt.where(
                or_(
                    SecurityAlert.rule_id.ilike(pattern),
                    SecurityAlert.rule_name.ilike(pattern),
                    SecurityAlert.mitre_technique.ilike(pattern),
                    SecurityAlert.source_ip.ilike(pattern),
                    SecurityAlert.description.ilike(pattern),
                )
            )

        with SessionLocal() as session:
            rows = session.scalars(
                stmt.order_by(SecurityAlert.created_at.desc(), SecurityAlert.id.desc()).limit(limit)
            ).all()
            return jsonify({"alerts": [row.to_dict() for row in rows]})

    @app.get("/api/alerts/<int:alert_id>")
    def get_alert_detail(alert_id: int):
        with SessionLocal() as session:
            alert = session.get(SecurityAlert, alert_id)
            if alert is None:
                return jsonify({"error": "Alert not found"}), 404
            evidence_ids = [int(eid) for eid in (alert.evidence_event_ids or []) if isinstance(eid, int)]
            evidence_events = []
            if evidence_ids:
                rows = session.scalars(
                    select(SecurityEvent)
                    .where(SecurityEvent.id.in_(evidence_ids))
                    .order_by(SecurityEvent.created_at.asc(), SecurityEvent.id.asc())
                ).all()
                evidence_events = [row.to_dict() for row in rows]
            return jsonify({"alert": alert.to_dict(), "evidence_events": evidence_events})

    @app.patch("/api/alerts/<int:alert_id>")
    def update_alert_status(alert_id: int):
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"error": "Request body must be a JSON object"}), 400

        new_status = str(payload.get("status", "")).strip().lower()
        if new_status not in ALLOWED_ALERT_STATUSES:
            return (
                jsonify(
                    {
                        "error": f"status must be one of: {', '.join(ALLOWED_ALERT_STATUSES)}"
                    }
                ),
                400,
            )

        with SessionLocal() as session:
            alert = session.get(SecurityAlert, alert_id)
            if alert is None:
                return jsonify({"error": "Alert not found"}), 404
            alert.status = new_status
            alert.updated_at = datetime.now(timezone.utc)
            session.commit()
            session.refresh(alert)
            return jsonify({"alert": alert.to_dict()}), 200

    @app.post("/api/events")
    def ingest_event():
        auth_error = require_ingestion_key()
        if auth_error is not None:
            return auth_error

        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"error": "Request body must be a JSON object"}), 400

        normalized, err = _validate_event_payload(payload)
        if err is not None:
            return jsonify({"error": err}), 400

        rules_config = load_rules_config(rules_config_path)

        with SessionLocal() as session:
            event = SecurityEvent(**normalized)
            session.add(event)
            session.flush()
            new_alerts = evaluate_event(session, event, rules_config=rules_config)
            session.commit()
            result = event.to_dict()

        return jsonify({"event": result, "new_alerts": new_alerts}), 201

    @app.post("/api/ingest/raw")
    def ingest_raw_logs():
        auth_error = require_ingestion_key()
        if auth_error is not None:
            return auth_error

        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"error": "Request body must be a JSON object"}), 400

        raw_logs = payload.get("raw_logs")
        raw_lines = payload.get("lines")
        if isinstance(raw_logs, str):
            lines = raw_logs.splitlines()
        elif isinstance(raw_lines, list) and all(isinstance(item, str) for item in raw_lines):
            lines = raw_lines
        else:
            return jsonify({"error": "Provide either 'raw_logs' (string) or 'lines' (string list)"}), 400

        if len(lines) > MAX_RAW_LOG_LINES:
            return jsonify({"error": f"Maximum {MAX_RAW_LOG_LINES} log lines per request"}), 400

        log_format = str(payload.get("format", "auto")).strip().lower()
        source_file = str(payload.get("source", "raw_replay")).strip()[:120] or "raw_replay"
        try:
            parsed_events, skipped = parse_log_lines(
                lines, log_format=log_format, source_file=source_file
            )
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

        if not parsed_events:
            return (
                jsonify(
                    {
                        "error": "No supported security log lines could be parsed",
                        "ingested_count": 0,
                        "skipped_count": len(skipped),
                        "skipped": skipped,
                    }
                ),
                400,
            )

        rules_config = load_rules_config(rules_config_path)
        stored_events: list[dict] = []
        created_alerts: list[str] = []

        with SessionLocal() as session:
            for item in parsed_events:
                normalized, err = _validate_event_payload(item)
                if err is not None:
                    skipped.append({"reason": err})
                    continue
                event = SecurityEvent(**normalized)
                session.add(event)
                session.flush()
                new_alerts = evaluate_event(session, event, rules_config=rules_config)
                created_alerts.extend(new_alerts)
                stored_events.append(event.to_dict())
            session.commit()

        return (
            jsonify(
                {
                    "ingested_count": len(stored_events),
                    "skipped_count": len(skipped),
                    "alerts_created": created_alerts,
                    "events": stored_events,
                    "skipped": skipped,
                }
            ),
            201,
        )

    return app


app = create_app() if (os.getenv("DB_PASSWORD") or os.getenv("DATABASE_URL")) else None

if __name__ == "__main__":
    if app is None:
        app = create_app()
    app.run(host="0.0.0.0", port=5000)
