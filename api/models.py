from datetime import datetime, timezone

from sqlalchemy import DateTime, Integer, JSON, String, Text, inspect, text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


def classify_event_source(details: dict | None) -> str:
    """Derive a clean ingestion source label from normalized event details."""
    if not isinstance(details, dict):
        return "api"
    source_file = str(details.get("source_file") or "").strip()
    if source_file:
        lower = source_file.lower()
        if lower in ("raw-ingest", "ui-replay", "raw_replay"):
            return "raw_replay"
        return source_file
    source = str(details.get("source") or "").strip().lower()
    if source in ("manual_demo", "simulation_lab"):
        return "simulation_lab"
    if source in ("raw_replay", "raw-ingest", "ui-replay"):
        return "raw_replay"
    if details.get("scenario") == "baseline_activity":
        return "simulator"
    fmt = str(details.get("source_format") or "").strip().lower()
    if fmt == "auth_log":
        return "auth.log"
    if fmt == "nginx_access":
        return "nginx-access.log"
    if source:
        return source
    return "api"


class SecurityEvent(Base):
    __tablename__ = "security_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True
    )
    source_ip: Mapped[str] = mapped_column(String(45), index=True)
    event_type: Mapped[str] = mapped_column(String(40), index=True)
    username: Mapped[str | None] = mapped_column(String(120), nullable=True)
    request_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    message: Mapped[str] = mapped_column(Text)
    details: Mapped[dict] = mapped_column(JSON, default=dict)

    def to_dict(self) -> dict:
        details = self.details or {}
        return {
            "id": self.id,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "source_ip": self.source_ip,
            "event_type": self.event_type,
            "username": self.username,
            "request_path": self.request_path,
            "message": self.message,
            "source": classify_event_source(details),
            "details": details,
        }


class SecurityAlert(Base):
    __tablename__ = "security_alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True
    )
    updated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=True
    )
    rule_id: Mapped[str | None] = mapped_column(String(20), nullable=True, index=True)
    rule_name: Mapped[str] = mapped_column(String(80), index=True)
    mitre_technique: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    severity: Mapped[str] = mapped_column(String(20), index=True)
    risk_score: Mapped[int] = mapped_column(Integer, default=50)
    source_ip: Mapped[str] = mapped_column(String(45), index=True)
    description: Mapped[str] = mapped_column(Text)
    evidence_event_ids: Mapped[list] = mapped_column(JSON, default=list)
    status: Mapped[str] = mapped_column(String(20), default="open", index=True)

    def to_dict(self) -> dict:
        timestamp = self.updated_at or self.created_at
        return {
            "id": self.id,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": timestamp.isoformat() if timestamp else None,
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "mitre_technique": self.mitre_technique,
            "severity": self.severity,
            "risk_score": self.risk_score if self.risk_score is not None else 50,
            "source_ip": self.source_ip,
            "description": self.description,
            "evidence_event_ids": list(self.evidence_event_ids or []),
            "status": self.status,
        }


def ensure_schema(engine) -> None:
    """Create tables and idempotently add new alert columns on existing volumes."""
    Base.metadata.create_all(engine)

    inspector = inspect(engine)
    if "security_alerts" not in inspector.get_table_names():
        return

    existing_cols = {col["name"] for col in inspector.get_columns("security_alerts")}
    is_postgres = engine.dialect.name == "postgresql"

    ddl_columns: list[tuple[str, str]] = [
        ("updated_at", "TIMESTAMPTZ" if is_postgres else "DATETIME"),
        ("rule_id", "VARCHAR(20)"),
        ("mitre_technique", "VARCHAR(32)"),
        ("risk_score", "INTEGER NOT NULL DEFAULT 50"),
        ("evidence_event_ids", "JSON NOT NULL DEFAULT '[]'" if is_postgres else "JSON DEFAULT '[]'"),
    ]

    with engine.begin() as conn:
        for col_name, col_type in ddl_columns:
            if col_name not in existing_cols:
                if is_postgres:
                    conn.execute(
                        text(
                            f"ALTER TABLE security_alerts ADD COLUMN IF NOT EXISTS {col_name} {col_type}"
                        )
                    )
                else:
                    conn.execute(text(f"ALTER TABLE security_alerts ADD COLUMN {col_name} {col_type}"))

        if is_postgres:
            conn.execute(
                text("CREATE INDEX IF NOT EXISTS ix_security_alerts_rule_id ON security_alerts (rule_id)")
            )
            conn.execute(
                text(
                    "CREATE INDEX IF NOT EXISTS ix_security_alerts_mitre_technique "
                    "ON security_alerts (mitre_technique)"
                )
            )

        # Backfill legacy midterm alerts so existing volume rows carry consistent metadata.
        conn.execute(
            text("UPDATE security_alerts SET updated_at = created_at WHERE updated_at IS NULL")
        )
        conn.execute(
            text(
                "UPDATE security_alerts "
                "SET rule_id = 'SB-R001', mitre_technique = 'T1110.001', risk_score = 75 "
                "WHERE rule_id IS NULL AND rule_name = 'repeated_authentication_failures'"
            )
        )
        conn.execute(
            text(
                "UPDATE security_alerts "
                "SET rule_id = 'SB-R002', mitre_technique = 'T1190', risk_score = 90 "
                "WHERE rule_id IS NULL AND rule_name = 'possible_path_traversal'"
            )
        )
