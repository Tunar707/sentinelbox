"""Explainable, config-driven detection engine for SentinelBox.

Supports 7 rules (SB-R001..SB-R007) loaded from ``api/rules.json`` with optional
environment variable overrides, MITRE ATT&CK metadata, alert deduplication
cooldown windows, risk scoring (0-100), and evidence event linking.
"""

from __future__ import annotations

import copy
import ipaddress
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from sqlalchemy import select
from sqlalchemy.orm import Session

from models import SecurityAlert, SecurityEvent

DEFAULT_RULES_PATH = Path(__file__).resolve().parent / "rules.json"
ACTIVE_ALERT_STATUSES = ("open", "investigating")
MAX_EVIDENCE_IDS = 50

HIGH_VALUE_TRAVERSAL_TARGETS = (
    "/etc/passwd",
    "/etc/shadow",
    "win.ini",
    "boot.ini",
    "/.env",
    "id_rsa",
)


def _as_utc(dt: datetime | None) -> datetime:
    if dt is None:
        return datetime.now(timezone.utc)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _env_int(name: str, fallback: int, minimum: int = 1) -> int:
    raw = os.getenv(name)
    if raw is None or not str(raw).strip():
        return max(minimum, int(fallback))
    try:
        return max(minimum, int(raw))
    except ValueError:
        return max(minimum, int(fallback))


def _is_loopback(ip_str: str | None) -> bool:
    if not ip_str:
        return False
    try:
        return ipaddress.ip_address(ip_str).is_loopback
    except ValueError:
        return False


def _normalize_username(username: str | None) -> str | None:
    if not username:
        return None
    cleaned = username.strip().lower()
    return cleaned or None


def _decode_path(path: str, max_decode_passes: int = 3) -> str:
    decoded = path
    for _ in range(max(1, max_decode_passes)):
        next_decoded = unquote(decoded)
        if next_decoded == decoded:
            break
        decoded = next_decoded
    return decoded.replace("\\", "/")


def looks_like_path_traversal(path: str | None, max_decode_passes: int = 3) -> bool:
    if not path:
        return False
    decoded = _decode_path(path, max_decode_passes=max_decode_passes).lower()
    return (
        "../" in decoded
        or decoded.startswith("..")
        or decoded.endswith("/..")
        or decoded == ".."
    )


def normalize_web_path(path: str | None, max_decode_passes: int = 3) -> str:
    if not path:
        return ""
    decoded = _decode_path(path, max_decode_passes=max_decode_passes)
    base = decoded.split("?", 1)[0].split("#", 1)[0].strip().lower()
    while "//" in base:
        base = base.replace("//", "/")
    if len(base) > 1 and base.endswith("/"):
        base = base.rstrip("/")
    return base


def matches_sensitive_endpoint(
    path: str | None,
    sensitive_endpoints: list[str],
    max_decode_passes: int = 3,
) -> str | None:
    clean_path = normalize_web_path(path, max_decode_passes=max_decode_passes)
    if not clean_path:
        return None
    for endpoint in sensitive_endpoints:
        target = normalize_web_path(endpoint, max_decode_passes=1)
        if not target:
            continue
        if clean_path == target or clean_path.startswith(target + "/"):
            return endpoint
        if target.endswith("/.env") and clean_path.startswith(target + "."):
            return endpoint
    return None


def extract_status_code(details: dict[str, Any] | None) -> int | None:
    if not isinstance(details, dict):
        return None
    raw = details.get("status_code")
    if raw is None:
        raw = details.get("http_status")
    if raw is None or isinstance(raw, bool):
        return None
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None


def load_rules_config(config_path: str | Path | None = None) -> dict[str, Any]:
    """Load rules.json and apply supported environment-variable overrides."""
    resolved = Path(config_path or os.getenv("RULES_CONFIG_PATH") or DEFAULT_RULES_PATH)
    with resolved.open("r", encoding="utf-8") as handle:
        data = json.load(handle)

    config = copy.deepcopy(data)
    default_dedupe = _env_int(
        "ALERT_DEDUPE_MINUTES",
        config.get("defaults", {}).get("dedupe_minutes", 10),
        minimum=1,
    )
    config.setdefault("defaults", {})["dedupe_minutes"] = default_dedupe

    env_dedupe_set = bool(os.getenv("ALERT_DEDUPE_MINUTES", "").strip())

    rules_by_name: dict[str, dict[str, Any]] = {}
    for rule in config.get("rules", []):
        rule_name = rule["rule_name"]
        params = rule.setdefault("parameters", {})
        if env_dedupe_set:
            rule["dedupe_minutes"] = default_dedupe
        else:
            rule["dedupe_minutes"] = max(1, int(rule.get("dedupe_minutes", default_dedupe)))

        if rule_name == "repeated_authentication_failures":
            params["threshold"] = _env_int("BRUTE_FORCE_THRESHOLD", params.get("threshold", 5), minimum=2)
            params["window_minutes"] = _env_int(
                "BRUTE_FORCE_WINDOW_MINUTES", params.get("window_minutes", 5), minimum=1
            )
        elif rule_name == "privilege_change_burst":
            params["threshold"] = _env_int("PRIV_CHANGE_THRESHOLD", params.get("threshold", 3), minimum=2)
            params["window_minutes"] = _env_int(
                "PRIV_CHANGE_WINDOW_MINUTES", params.get("window_minutes", 10), minimum=1
            )
        elif rule_name == "web_recon_directory_scanning":
            params["distinct_paths_threshold"] = _env_int(
                "WEB_RECON_THRESHOLD", params.get("distinct_paths_threshold", 10), minimum=2
            )
            params["window_minutes"] = _env_int(
                "WEB_RECON_WINDOW_MINUTES", params.get("window_minutes", 2), minimum=1
            )
        elif rule_name == "successful_login_after_brute_force":
            fallback_threshold = _env_int(
                "BRUTE_FORCE_THRESHOLD", params.get("prior_failure_threshold", 5), minimum=2
            )
            params["prior_failure_threshold"] = _env_int(
                "COMPROMISE_FAILURE_THRESHOLD", fallback_threshold, minimum=2
            )
            params["window_minutes"] = _env_int(
                "COMPROMISE_WINDOW_MINUTES", params.get("window_minutes", 15), minimum=1
            )
        elif rule_name == "password_spraying":
            params["distinct_users_threshold"] = _env_int(
                "SPRAY_DISTINCT_USERS_THRESHOLD", params.get("distinct_users_threshold", 4), minimum=2
            )
            params["window_minutes"] = _env_int(
                "SPRAY_WINDOW_MINUTES", params.get("window_minutes", 10), minimum=1
            )
        elif rule_name == "post_compromise_privilege_escalation":
            params["post_login_window_minutes"] = _env_int(
                "POST_COMPROMISE_WINDOW_MINUTES", params.get("post_login_window_minutes", 20), minimum=1
            )
            params["prior_failure_window_minutes"] = _env_int(
                "COMPROMISE_WINDOW_MINUTES", params.get("prior_failure_window_minutes", 15), minimum=1
            )
            params["prior_failure_threshold"] = _env_int(
                "BRUTE_FORCE_THRESHOLD", params.get("prior_failure_threshold", 5), minimum=2
            )

        rules_by_name[rule_name] = rule

    config["rules_by_name"] = rules_by_name
    return config


def get_rules_catalog(config_path: str | Path | None = None) -> list[dict[str, Any]]:
    """Return effective rule definitions for API and dashboard inspection."""
    config = load_rules_config(config_path)
    return list(config.get("rules", []))


def _dedupe_evidence_ids(event_ids: list[int | None]) -> list[int]:
    unique_ids = sorted({int(eid) for eid in event_ids if eid is not None})
    if len(unique_ids) > MAX_EVIDENCE_IDS:
        return unique_ids[-MAX_EVIDENCE_IDS:]
    return unique_ids


def _clamp_risk(score: int) -> int:
    return max(0, min(100, int(score)))


def create_alert_once(
    session: Session,
    *,
    rule_id: str | None,
    rule_name: str,
    mitre_technique: str | None,
    severity: str,
    risk_score: int,
    source_ip: str,
    description: str,
    evidence_event_ids: list[int | None] | None = None,
    dedupe_minutes: int = 10,
    reference_time: datetime | None = None,
) -> bool:
    """Create one active alert per rule/source during the cooldown window."""
    now = _as_utc(reference_time)
    cutoff = now - timedelta(minutes=max(1, int(dedupe_minutes)))
    existing = session.scalar(
        select(SecurityAlert.id)
        .where(
            SecurityAlert.rule_name == rule_name,
            SecurityAlert.source_ip == source_ip,
            SecurityAlert.status.in_(ACTIVE_ALERT_STATUSES),
            SecurityAlert.created_at >= cutoff,
            SecurityAlert.created_at <= now,
        )
        .limit(1)
    )
    if existing:
        return False

    session.add(
        SecurityAlert(
            created_at=now,
            updated_at=now,
            rule_id=rule_id,
            rule_name=rule_name,
            mitre_technique=mitre_technique,
            severity=severity,
            risk_score=_clamp_risk(risk_score),
            source_ip=source_ip,
            description=description,
            evidence_event_ids=_dedupe_evidence_ids(evidence_event_ids or []),
        )
    )
    return True


def _eval_repeated_auth_failures(
    session: Session, event: SecurityEvent, rule: dict[str, Any], event_time: datetime
) -> bool:
    params = rule["parameters"]
    threshold = int(params["threshold"])
    window_minutes = int(params["window_minutes"])
    cutoff = event_time - timedelta(minutes=window_minutes)

    matching_ids = list(
        session.scalars(
            select(SecurityEvent.id).where(
                SecurityEvent.source_ip == event.source_ip,
                SecurityEvent.event_type == "auth_failure",
                SecurityEvent.created_at >= cutoff,
                SecurityEvent.created_at <= event_time,
            )
        ).all()
    )
    if len(matching_ids) < threshold:
        return False

    risk = int(rule.get("base_risk_score", 75)) + min(20, (len(matching_ids) - threshold) * 3)
    return create_alert_once(
        session,
        rule_id=rule["rule_id"],
        rule_name=rule["rule_name"],
        mitre_technique=rule.get("mitre_technique"),
        severity=rule["severity"],
        risk_score=risk,
        source_ip=event.source_ip,
        description=(
            f"Detected {len(matching_ids)} failed login attempts from {event.source_ip} "
            f"within {window_minutes} minutes (threshold: {threshold})."
        ),
        evidence_event_ids=matching_ids,
        dedupe_minutes=rule["dedupe_minutes"],
        reference_time=event_time,
    )


def _eval_path_traversal(
    session: Session, event: SecurityEvent, rule: dict[str, Any], event_time: datetime
) -> bool:
    max_passes = int(rule["parameters"].get("max_decode_passes", 3))
    if not looks_like_path_traversal(event.request_path, max_decode_passes=max_passes):
        return False

    decoded_lower = _decode_path(event.request_path or "", max_decode_passes=max_passes).lower()
    bonus = 5 if any(target in decoded_lower for target in HIGH_VALUE_TRAVERSAL_TARGETS) else 0
    risk = int(rule.get("base_risk_score", 90)) + bonus

    return create_alert_once(
        session,
        rule_id=rule["rule_id"],
        rule_name=rule["rule_name"],
        mitre_technique=rule.get("mitre_technique"),
        severity=rule["severity"],
        risk_score=risk,
        source_ip=event.source_ip,
        description=(
            f"A web request from {event.source_ip} contained a path traversal pattern: "
            f"{event.request_path}."
        ),
        evidence_event_ids=[event.id],
        dedupe_minutes=rule["dedupe_minutes"],
        reference_time=event_time,
    )


def _eval_privilege_change_burst(
    session: Session, event: SecurityEvent, rule: dict[str, Any], event_time: datetime
) -> bool:
    params = rule["parameters"]
    threshold = int(params["threshold"])
    window_minutes = int(params["window_minutes"])
    cutoff = event_time - timedelta(minutes=window_minutes)

    matching_ids = list(
        session.scalars(
            select(SecurityEvent.id).where(
                SecurityEvent.source_ip == event.source_ip,
                SecurityEvent.event_type == "privilege_change",
                SecurityEvent.created_at >= cutoff,
                SecurityEvent.created_at <= event_time,
            )
        ).all()
    )
    if len(matching_ids) < threshold:
        return False

    risk = int(rule.get("base_risk_score", 80)) + min(15, (len(matching_ids) - threshold) * 5)
    return create_alert_once(
        session,
        rule_id=rule["rule_id"],
        rule_name=rule["rule_name"],
        mitre_technique=rule.get("mitre_technique"),
        severity=rule["severity"],
        risk_score=risk,
        source_ip=event.source_ip,
        description=(
            f"Detected {len(matching_ids)} privilege-change events from {event.source_ip} "
            f"within {window_minutes} minutes (threshold: {threshold})."
        ),
        evidence_event_ids=matching_ids,
        dedupe_minutes=rule["dedupe_minutes"],
        reference_time=event_time,
    )


def _eval_web_recon_scanning(
    session: Session, event: SecurityEvent, rule: dict[str, Any], event_time: datetime
) -> bool:
    params = rule["parameters"]
    distinct_threshold = int(params["distinct_paths_threshold"])
    window_minutes = int(params["window_minutes"])
    error_codes = {int(code) for code in params.get("error_status_codes", [403, 404])}
    sensitive_endpoints = list(params.get("sensitive_endpoints", []))

    sensitive_hit = matches_sensitive_endpoint(event.request_path, sensitive_endpoints)
    current_status = extract_status_code(event.details)

    distinct_paths: set[str] = set()
    scan_event_ids: list[int] = []

    if current_status in error_codes:
        cutoff = event_time - timedelta(minutes=window_minutes)
        recent_web = session.scalars(
            select(SecurityEvent).where(
                SecurityEvent.source_ip == event.source_ip,
                SecurityEvent.event_type == "web_request",
                SecurityEvent.created_at >= cutoff,
                SecurityEvent.created_at <= event_time,
            )
        ).all()
        for web_evt in recent_web:
            code = extract_status_code(web_evt.details)
            norm_path = normalize_web_path(web_evt.request_path)
            if code in error_codes and norm_path:
                distinct_paths.add(norm_path)
                scan_event_ids.append(web_evt.id)

    directory_scan_hit = len(distinct_paths) >= distinct_threshold
    if not sensitive_hit and not directory_scan_hit:
        return False

    base_risk = int(rule.get("base_risk_score", 65))
    evidence_ids: list[int | None] = [event.id]
    if directory_scan_hit:
        evidence_ids.extend(scan_event_ids)

    if sensitive_hit and directory_scan_hit:
        risk = base_risk + 20
        description = (
            f"Web reconnaissance from {event.source_ip}: probed sensitive endpoint '{sensitive_hit}' "
            f"({event.request_path}) alongside {len(distinct_paths)} distinct HTTP "
            f"{'/'.join(str(c) for c in sorted(error_codes))} paths in {window_minutes} minutes."
        )
    elif sensitive_hit:
        risk = base_risk + 15
        description = (
            f"Sensitive endpoint probe from {event.source_ip}: requested '{event.request_path}' "
            f"(matched protected target '{sensitive_hit}')."
        )
    else:
        risk = base_risk + min(20, (len(distinct_paths) - distinct_threshold) * 2)
        description = (
            f"Directory scanning detected from {event.source_ip}: {len(distinct_paths)} distinct "
            f"HTTP {'/'.join(str(c) for c in sorted(error_codes))} paths within {window_minutes} "
            f"minutes (threshold: {distinct_threshold})."
        )

    return create_alert_once(
        session,
        rule_id=rule["rule_id"],
        rule_name=rule["rule_name"],
        mitre_technique=rule.get("mitre_technique"),
        severity=rule["severity"],
        risk_score=risk,
        source_ip=event.source_ip,
        description=description,
        evidence_event_ids=evidence_ids,
        dedupe_minutes=rule["dedupe_minutes"],
        reference_time=event_time,
    )


def _eval_login_after_brute_force(
    session: Session, event: SecurityEvent, rule: dict[str, Any], event_time: datetime
) -> bool:
    params = rule["parameters"]
    threshold = int(params["prior_failure_threshold"])
    window_minutes = int(params["window_minutes"])
    cutoff = event_time - timedelta(minutes=window_minutes)

    failure_ids = list(
        session.scalars(
            select(SecurityEvent.id).where(
                SecurityEvent.source_ip == event.source_ip,
                SecurityEvent.event_type == "auth_failure",
                SecurityEvent.created_at >= cutoff,
                SecurityEvent.created_at <= event_time,
            )
        ).all()
    )
    if len(failure_ids) < threshold:
        return False

    risk = int(rule.get("base_risk_score", 92)) + min(8, (len(failure_ids) - threshold) * 2)
    account = event.username or "unknown"
    return create_alert_once(
        session,
        rule_id=rule["rule_id"],
        rule_name=rule["rule_name"],
        mitre_technique=rule.get("mitre_technique"),
        severity=rule["severity"],
        risk_score=risk,
        source_ip=event.source_ip,
        description=(
            f"Possible account compromise: successful login for '{account}' from {event.source_ip} "
            f"after {len(failure_ids)} failed attempts within {window_minutes} minutes."
        ),
        evidence_event_ids=[*failure_ids, event.id],
        dedupe_minutes=rule["dedupe_minutes"],
        reference_time=event_time,
    )


def _eval_password_spraying(
    session: Session, event: SecurityEvent, rule: dict[str, Any], event_time: datetime
) -> bool:
    params = rule["parameters"]
    threshold = int(params["distinct_users_threshold"])
    window_minutes = int(params["window_minutes"])
    cutoff = event_time - timedelta(minutes=window_minutes)

    recent_failures = session.scalars(
        select(SecurityEvent).where(
            SecurityEvent.source_ip == event.source_ip,
            SecurityEvent.event_type == "auth_failure",
            SecurityEvent.created_at >= cutoff,
            SecurityEvent.created_at <= event_time,
        )
    ).all()

    distinct_users: set[str] = set()
    evidence_ids: list[int] = []
    for fail_evt in recent_failures:
        norm_user = _normalize_username(fail_evt.username)
        if norm_user:
            distinct_users.add(norm_user)
            evidence_ids.append(fail_evt.id)

    if len(distinct_users) < threshold:
        return False

    risk = int(rule.get("base_risk_score", 82)) + min(18, (len(distinct_users) - threshold) * 3)
    sample_users = ", ".join(sorted(distinct_users)[:6])
    return create_alert_once(
        session,
        rule_id=rule["rule_id"],
        rule_name=rule["rule_name"],
        mitre_technique=rule.get("mitre_technique"),
        severity=rule["severity"],
        risk_score=risk,
        source_ip=event.source_ip,
        description=(
            f"Password spraying detected from {event.source_ip}: failed authentication across "
            f"{len(distinct_users)} distinct accounts ({sample_users}) within {window_minutes} minutes "
            f"(threshold: {threshold})."
        ),
        evidence_event_ids=evidence_ids,
        dedupe_minutes=rule["dedupe_minutes"],
        reference_time=event_time,
    )


def _eval_post_compromise_priv_esc(
    session: Session,
    event: SecurityEvent,
    rule: dict[str, Any],
    event_time: datetime,
    rules_by_name: dict[str, dict[str, Any]],
) -> bool:
    params = rule["parameters"]
    post_login_window = int(params["post_login_window_minutes"])
    prior_fail_window = int(params["prior_failure_window_minutes"])
    prior_fail_threshold = int(params["prior_failure_threshold"])
    spray_threshold = int(
        rules_by_name.get("password_spraying", {})
        .get("parameters", {})
        .get("distinct_users_threshold", 4)
    )

    login_cutoff = event_time - timedelta(minutes=post_login_window)
    recent_logins = session.scalars(
        select(SecurityEvent)
        .where(
            SecurityEvent.event_type == "auth_success",
            SecurityEvent.created_at >= login_cutoff,
            SecurityEvent.created_at <= event_time,
        )
        .order_by(SecurityEvent.created_at.desc())
    ).all()

    event_user = _normalize_username(event.username)
    event_is_loopback = _is_loopback(event.source_ip)

    candidate_logins: list[SecurityEvent] = []
    for login_evt in recent_logins:
        login_user = _normalize_username(login_evt.username)
        same_user = bool(event_user and login_user and event_user == login_user)
        same_ip = login_evt.source_ip == event.source_ip
        if event_is_loopback:
            if same_user or (same_ip and (not event_user or not login_user)):
                candidate_logins.append(login_evt)
        else:
            if same_ip or same_user:
                candidate_logins.append(login_evt)

    if not candidate_logins:
        return False

    trigger_alert_rules = (
        "repeated_authentication_failures",
        "password_spraying",
        "successful_login_after_brute_force",
    )

    for login_evt in candidate_logins:
        login_time = _as_utc(login_evt.created_at)
        fail_cutoff = login_time - timedelta(minutes=prior_fail_window)
        login_user = _normalize_username(login_evt.username)

        prior_failures = session.scalars(
            select(SecurityEvent).where(
                SecurityEvent.event_type == "auth_failure",
                SecurityEvent.created_at >= fail_cutoff,
                SecurityEvent.created_at <= login_time,
            )
        ).all()

        matched_fail_ids: list[int] = []
        distinct_ip_users: set[str] = set()
        for fail_evt in prior_failures:
            fail_user = _normalize_username(fail_evt.username)
            matches_ip = fail_evt.source_ip == login_evt.source_ip
            matches_user = bool(login_user and fail_user and fail_user == login_user)
            if matches_ip or matches_user:
                matched_fail_ids.append(fail_evt.id)
            if matches_ip and fail_user:
                distinct_ip_users.add(fail_user)

        ips_to_check = {login_evt.source_ip, event.source_ip}
        active_alerts = session.scalars(
            select(SecurityAlert).where(
                SecurityAlert.rule_name.in_(trigger_alert_rules),
                SecurityAlert.status.in_(ACTIVE_ALERT_STATUSES),
                SecurityAlert.source_ip.in_(ips_to_check),
                SecurityAlert.created_at >= fail_cutoff,
                SecurityAlert.created_at <= event_time,
            )
        ).all()

        has_prior_failures = (
            len(matched_fail_ids) >= prior_fail_threshold
            or len(distinct_ip_users) >= spray_threshold
        )
        has_active_alert = bool(active_alerts)

        if not has_prior_failures and not has_active_alert:
            continue

        evidence_ids: list[int | None] = [*matched_fail_ids, login_evt.id, event.id]
        for prior_alert in active_alerts:
            evidence_ids.extend(prior_alert.evidence_event_ids or [])

        alert_ip = (
            login_evt.source_ip
            if event_is_loopback and not _is_loopback(login_evt.source_ip)
            else event.source_ip
        )
        account = event.username or login_evt.username or "unknown"
        risk = int(rule.get("base_risk_score", 98)) + (2 if (has_prior_failures and has_active_alert) else 0)

        reason_parts: list[str] = []
        if has_prior_failures:
            reason_parts.append(f"{len(matched_fail_ids)} prior auth failures")
        if has_active_alert:
            alert_ids = ", ".join(sorted({a.rule_id or a.rule_name for a in active_alerts}))
            reason_parts.append(f"active alert(s): {alert_ids}")

        return create_alert_once(
            session,
            rule_id=rule["rule_id"],
            rule_name=rule["rule_name"],
            mitre_technique=rule.get("mitre_technique"),
            severity=rule["severity"],
            risk_score=risk,
            source_ip=alert_ip,
            description=(
                f"Multi-stage kill chain detected for account '{account}' (source {alert_ip}): "
                f"privilege change occurred within {post_login_window} minutes of login after "
                f"{' and '.join(reason_parts)}."
            ),
            evidence_event_ids=evidence_ids,
            dedupe_minutes=rule["dedupe_minutes"],
            reference_time=event_time,
        )

    return False


def evaluate_event(
    session: Session,
    event: SecurityEvent,
    rules_config: dict[str, Any] | None = None,
) -> list[str]:
    """Evaluate one stored event against all enabled rules and return created rule names."""
    config = rules_config if rules_config is not None else load_rules_config()
    rules_by_name: dict[str, dict[str, Any]] = config.get("rules_by_name", {})
    event_time = _as_utc(event.created_at)
    created: list[str] = []

    def is_enabled(name: str) -> dict[str, Any] | None:
        rule = rules_by_name.get(name)
        if rule and rule.get("enabled", True):
            return rule
        return None

    if event.event_type == "auth_failure":
        if rule := is_enabled("repeated_authentication_failures"):
            if _eval_repeated_auth_failures(session, event, rule, event_time):
                created.append(rule["rule_name"])
        if rule := is_enabled("password_spraying"):
            if _eval_password_spraying(session, event, rule, event_time):
                created.append(rule["rule_name"])

    if event.event_type == "web_request":
        if rule := is_enabled("possible_path_traversal"):
            if _eval_path_traversal(session, event, rule, event_time):
                created.append(rule["rule_name"])
        if rule := is_enabled("web_recon_directory_scanning"):
            if _eval_web_recon_scanning(session, event, rule, event_time):
                created.append(rule["rule_name"])

    if event.event_type == "auth_success":
        if rule := is_enabled("successful_login_after_brute_force"):
            if _eval_login_after_brute_force(session, event, rule, event_time):
                created.append(rule["rule_name"])

    if event.event_type == "privilege_change":
        if rule := is_enabled("privilege_change_burst"):
            if _eval_privilege_change_burst(session, event, rule, event_time):
                created.append(rule["rule_name"])
        if rule := is_enabled("post_compromise_privilege_escalation"):
            if _eval_post_compromise_priv_esc(session, event, rule, event_time, rules_by_name):
                created.append(rule["rule_name"])

    return created
