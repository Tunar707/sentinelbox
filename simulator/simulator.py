"""Publish low-noise synthetic baseline telemetry to the SentinelBox API.

Attack-like scenarios are intentionally triggered on demand from the dashboard's
Simulation Lab so the classroom demonstration is predictable and repeatable.
"""

import json
import os
import time
import urllib.error
import urllib.request

API_URL = os.getenv("API_URL", "http://api:5000").rstrip("/")
INGESTION_API_KEY = os.getenv("INGESTION_API_KEY", "").strip()
INTERVAL = max(20, int(os.getenv("SIM_INTERVAL_SECONDS", "60")))


def request_json(path: str, payload: dict | None = None):
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
        if INGESTION_API_KEY:
            headers["X-API-Key"] = INGESTION_API_KEY
    request = urllib.request.Request(API_URL + path, data=data, headers=headers)
    with urllib.request.urlopen(request, timeout=5) as response:
        body = response.read().decode("utf-8")
        return response.status, json.loads(body) if body else {}


def wait_for_api() -> None:
    while True:
        try:
            status, _ = request_json("/healthz")
            if status == 200:
                print("[simulator] Detection API is ready.", flush=True)
                return
        except (urllib.error.URLError, TimeoutError, ValueError) as exc:
            print(f"[simulator] Waiting for API: {exc}", flush=True)
        time.sleep(3)


def send_event(event: dict) -> None:
    try:
        status, result = request_json("/api/events", event)
        print(
            f"[simulator] HTTP {status}: {event['event_type']} from "
            f"{event['source_ip']} | new alerts: {result.get('new_alerts', [])}",
            flush=True,
        )
    except (urllib.error.URLError, TimeoutError, ValueError) as exc:
        print(f"[simulator] Event delivery failed: {exc}", flush=True)


def publish_baseline(cycle: int) -> None:
    """Send benign events to keep the event stream active without alert spam."""
    send_event(
        {
            "source_ip": "192.0.2.10",
            "event_type": "auth_success",
            "username": "analyst",
            "message": f"Synthetic successful login (baseline cycle {cycle})",
            "details": {"scenario": "baseline_activity", "cycle": cycle},
        }
    )
    send_event(
        {
            "source_ip": "192.0.2.10",
            "event_type": "web_request",
            "username": "analyst",
            "request_path": "/portal/home",
            "message": "Synthetic normal request to the portal",
            "details": {"scenario": "baseline_activity", "method": "GET", "cycle": cycle},
        }
    )


if __name__ == "__main__":
    print(
        f"[simulator] Starting baseline telemetry generator; interval={INTERVAL}s. "
        "Use the dashboard Simulation Lab for controlled detection scenarios.",
        flush=True,
    )
    wait_for_api()
    cycle = 1
    while True:
        publish_baseline(cycle)
        cycle += 1
        time.sleep(INTERVAL)
