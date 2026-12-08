"""Self-contained stdlib parsers for Linux auth.log and Nginx access logs."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timedelta, timezone
from typing import Any

SYSLOG_PREFIX_RE = re.compile(
    r"^(?P<ts>(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)|"
    r"(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}))\s+"
    r"(?P<host>\S+)\s+(?P<process>[A-Za-z0-9_.\-/]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<body>.*)$"
)

SSH_FAILED_RE = re.compile(
    r"^Failed\s+(?P<method>\S+)\s+for\s+(?P<invalid>invalid user\s+)?(?P<user>\S+)\s+"
    r"from\s+(?P<ip>[0-9A-Fa-f:.]+)\s+port\s+(?P<port>\d+)"
)

SSH_ACCEPTED_RE = re.compile(
    r"^Accepted\s+(?P<method>\S+)\s+for\s+(?P<user>\S+)\s+"
    r"from\s+(?P<ip>[0-9A-Fa-f:.]+)\s+port\s+(?P<port>\d+)"
)

SUDO_RE = re.compile(
    r"^\s*(?P<user>[A-Za-z0-9_.\-]+)\s*:\s*.*?"
    r"(?:USER=(?P<target_user>\S+))?\s*;\s*COMMAND=(?P<command>.+)$"
)

USERMOD_GROUP_RE = re.compile(
    r"^add\s+'(?P<user>[^']+)'\s+to\s+(?:shadow\s+)?group\s+'(?P<group>[^']+)'"
)

NGINX_COMBINED_RE = re.compile(
    r'^(?P<ip>[0-9A-Fa-f:.]+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)(?:\s+HTTP/(?P<http_ver>[^"]+))?"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\d+|-)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)


def parse_syslog_timestamp(raw_ts: str, reference_time: datetime | None = None) -> datetime:
    ref = reference_time or datetime.now(timezone.utc)
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=timezone.utc)
    else:
        ref = ref.astimezone(timezone.utc)

    cleaned = raw_ts.strip()
    if len(cleaned) >= 19 and cleaned[4] == "-":
        parsed = datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)

    normalized = re.sub(r"\s+", " ", cleaned)
    parsed = datetime.strptime(f"{ref.year} {normalized}", "%Y %b %d %H:%M:%S").replace(
        tzinfo=timezone.utc
    )
    if parsed > ref + timedelta(days=1):
        parsed = parsed.replace(year=ref.year - 1)
    return parsed


def parse_nginx_timestamp(raw_ts: str) -> datetime:
    return datetime.strptime(raw_ts.strip(), "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc)


def _validate_ip(raw_ip: str) -> str | None:
    try:
        return str(ipaddress.ip_address(raw_ip.strip()))
    except ValueError:
        return None


def parse_auth_log_line(
    line: str,
    *,
    reference_time: datetime | None = None,
    source_file: str | None = None,
) -> dict[str, Any] | None:
    match = SYSLOG_PREFIX_RE.match(line.strip())
    if not match:
        return None

    try:
        created_at = parse_syslog_timestamp(match.group("ts"), reference_time=reference_time)
    except ValueError:
        return None

    process = match.group("process").lower()
    body = match.group("body").strip()
    base_details: dict[str, Any] = {
        "source_format": "auth_log",
        "host": match.group("host"),
        "service": process,
        "collector": "log-collector",
        "raw_line": line.strip()[:500],
    }
    if source_file:
        base_details["source_file"] = source_file

    if "sshd" in process:
        failed = SSH_FAILED_RE.match(body)
        if failed:
            ip = _validate_ip(failed.group("ip"))
            if not ip:
                return None
            username = failed.group("user")[:120]
            return {
                "created_at": created_at.isoformat(),
                "source_ip": ip,
                "event_type": "auth_failure",
                "username": username,
                "request_path": None,
                "message": f"SSH failed {failed.group('method')} login for {username} from {ip}",
                "details": {
                    **base_details,
                    "auth_method": failed.group("method"),
                    "invalid_user": bool(failed.group("invalid")),
                    "port": int(failed.group("port")),
                },
            }

        accepted = SSH_ACCEPTED_RE.match(body)
        if accepted:
            ip = _validate_ip(accepted.group("ip"))
            if not ip:
                return None
            username = accepted.group("user")[:120]
            return {
                "created_at": created_at.isoformat(),
                "source_ip": ip,
                "event_type": "auth_success",
                "username": username,
                "request_path": None,
                "message": f"SSH accepted {accepted.group('method')} login for {username} from {ip}",
                "details": {
                    **base_details,
                    "auth_method": accepted.group("method"),
                    "port": int(accepted.group("port")),
                },
            }

    if process == "sudo":
        sudo_match = SUDO_RE.match(body)
        if sudo_match:
            username = sudo_match.group("user")[:120]
            target_user = (sudo_match.group("target_user") or "root")[:120]
            command = sudo_match.group("command").strip()[:300]
            return {
                "created_at": created_at.isoformat(),
                "source_ip": "127.0.0.1",
                "event_type": "privilege_change",
                "username": username,
                "request_path": None,
                "message": f"sudo privilege elevation by {username} as {target_user}: {command}",
                "details": {
                    **base_details,
                    "target_user": target_user,
                    "command": command,
                },
            }

    if process == "usermod":
        um_match = USERMOD_GROUP_RE.match(body)
        if um_match:
            username = um_match.group("user")[:120]
            group = um_match.group("group")[:120]
            return {
                "created_at": created_at.isoformat(),
                "source_ip": "127.0.0.1",
                "event_type": "privilege_change",
                "username": username,
                "request_path": None,
                "message": f"usermod added {username} to privileged group {group}",
                "details": {**base_details, "target_group": group},
            }

    return None


def parse_nginx_access_line(
    line: str,
    *,
    source_file: str | None = None,
) -> dict[str, Any] | None:
    match = NGINX_COMBINED_RE.match(line.strip())
    if not match:
        return None

    ip = _validate_ip(match.group("ip"))
    if not ip:
        return None

    try:
        created_at = parse_nginx_timestamp(match.group("ts"))
    except ValueError:
        return None

    raw_user = match.group("user").strip()
    username = None if raw_user in ("", "-") else raw_user[:120]
    method = match.group("method")
    path = match.group("path")[:2000]
    status_code = int(match.group("status"))
    raw_bytes = match.group("bytes")
    bytes_sent = 0 if raw_bytes == "-" else int(raw_bytes)

    details: dict[str, Any] = {
        "source_format": "nginx_access",
        "method": method,
        "status_code": status_code,
        "bytes_sent": bytes_sent,
        "collector": "log-collector",
        "raw_line": line.strip()[:500],
    }
    if match.group("ua"):
        details["user_agent"] = match.group("ua")[:300]
    if source_file:
        details["source_file"] = source_file

    return {
        "created_at": created_at.isoformat(),
        "source_ip": ip,
        "event_type": "web_request",
        "username": username,
        "request_path": path,
        "message": f"Nginx {method} {path} -> HTTP {status_code}",
        "details": details,
    }


def parse_log_line(
    line: str,
    *,
    log_format: str = "auto",
    reference_time: datetime | None = None,
    source_file: str | None = None,
) -> dict[str, Any] | None:
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    fmt = (log_format or "auto").strip().lower()
    if fmt in ("auth_log", "auth", "syslog"):
        return parse_auth_log_line(stripped, reference_time=reference_time, source_file=source_file)
    if fmt in ("nginx", "nginx_access"):
        return parse_nginx_access_line(stripped, source_file=source_file)
    event = parse_nginx_access_line(stripped, source_file=source_file)
    if event is not None:
        return event
    return parse_auth_log_line(stripped, reference_time=reference_time, source_file=source_file)
