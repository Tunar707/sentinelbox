"""Lightweight polling log collector for SentinelBox.

Reads Linux SSH auth.log and Nginx access log files from a read-only mount
(/logs), normalizes them into the unified SecurityEvent schema, and ships new
records to the Detection API over ingestion_net using X-API-Key auth.
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path

from parser import parse_log_line

API_URL = os.getenv("API_URL", "http://api:5000").rstrip("/")
INGESTION_API_KEY = os.getenv("INGESTION_API_KEY", "").strip()
LOG_DIR = Path(os.getenv("LOG_DIR", "/logs"))
STATE_FILE = Path(os.getenv("STATE_FILE", "/tmp/collector-offsets.json"))
POLL_INTERVAL = max(5, int(os.getenv("POLL_INTERVAL_SECONDS", "30")))


def request_json(path: str, payload: dict | None = None) -> tuple[int, dict]:
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
        if INGESTION_API_KEY:
            headers["X-API-Key"] = INGESTION_API_KEY
    req = urllib.request.Request(API_URL + path, data=data, headers=headers)
    with urllib.request.urlopen(req, timeout=5) as response:
        body = response.read().decode("utf-8")
        return response.status, json.loads(body) if body else {}


def wait_for_api() -> None:
    while True:
        try:
            status, _ = request_json("/healthz")
            if status == 200:
                print("[log-collector] Detection API is ready.", flush=True)
                return
        except (urllib.error.URLError, TimeoutError, ValueError) as exc:
            print(f"[log-collector] Waiting for API: {exc}", flush=True)
        time.sleep(3)


def load_offsets() -> dict[str, int]:
    if not STATE_FILE.exists():
        return {}
    try:
        data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
        return {str(k): max(0, int(v)) for k, v in data.items()} if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_offsets(offsets: dict[str, int]) -> None:
    tmp_path = STATE_FILE.with_suffix(".tmp")
    tmp_path.write_text(json.dumps(offsets, indent=2), encoding="utf-8")
    tmp_path.replace(STATE_FILE)


def guess_format(filename: str) -> str:
    lower = filename.lower()
    if "nginx" in lower or "access" in lower:
        return "nginx"
    if "auth" in lower or "syslog" in lower or "secure" in lower:
        return "auth_log"
    return "auto"


def poll_once(offsets: dict[str, int]) -> int:
    if not LOG_DIR.exists():
        print(f"[log-collector] Log directory {LOG_DIR} not found.", flush=True)
        return 0

    shipped = 0
    for log_path in sorted(LOG_DIR.glob("*.log")):
        if not log_path.is_file():
            continue
        key = log_path.name
        try:
            file_size = log_path.stat().st_size
        except OSError as exc:
            print(f"[log-collector] Cannot stat {log_path}: {exc}", flush=True)
            continue

        offset = offsets.get(key, 0)
        if file_size < offset:
            offset = 0  # File truncated or rotated
        if file_size == offset:
            continue

        fmt = guess_format(key)
        new_offset = offset
        file_shipped = 0
        file_alerts: list[str] = []

        with log_path.open("rb") as handle:
            handle.seek(offset)
            while True:
                raw_bytes = handle.readline()
                if not raw_bytes:
                    break
                line_text = raw_bytes.decode("utf-8", errors="replace")
                event = parse_log_line(line_text, log_format=fmt, source_file=key)
                if event is None:
                    new_offset = handle.tell()
                    continue
                try:
                    _, result = request_json("/api/events", event)
                except (urllib.error.URLError, TimeoutError, ValueError) as exc:
                    print(
                        f"[log-collector] Delivery paused on {key} at byte {new_offset}: {exc}",
                        flush=True,
                    )
                    break
                new_offset = handle.tell()
                file_shipped += 1
                shipped += 1
                file_alerts.extend(result.get("new_alerts", []))

        if new_offset != offset:
            offsets[key] = new_offset
            save_offsets(offsets)
            print(
                f"[log-collector] Processed {key}: shipped={file_shipped} events, "
                f"offset={new_offset}/{file_size} bytes, alerts={file_alerts}",
                flush=True,
            )

    return shipped


if __name__ == "__main__":
    print(
        f"[log-collector] Starting hardened log collector; dir={LOG_DIR}, poll={POLL_INTERVAL}s",
        flush=True,
    )
    wait_for_api()
    offsets = load_offsets()
    while True:
        poll_once(offsets)
        time.sleep(POLL_INTERVAL)
