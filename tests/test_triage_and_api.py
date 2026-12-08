"""Unit tests for alert triage, evidence lookup, summary breakdowns, and filtered queries."""

from __future__ import annotations

import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "api"))
from models import SecurityEvent

try:
    from app import create_app

    HAS_FLASK = True
except ModuleNotFoundError:
    create_app = None
    HAS_FLASK = False


@unittest.skipUnless(HAS_FLASK, "Flask is not installed in this Python environment")
class AlertTriageAndFilterApiTests(unittest.TestCase):
    def setUp(self):
        self.api_key = "triage-test-key-456"
        self.app = create_app(
            database_url="sqlite+pysqlite:///:memory:",
            ingestion_api_key=self.api_key,
        )
        self.client = self.app.test_client()
        self.headers = {"X-API-Key": self.api_key}

        # Seed realistic raw auth + nginx logs + simulator baseline event
        root = Path(__file__).resolve().parents[1] / "sample-logs"
        self.client.post(
            "/api/ingest/raw",
            json={"raw_logs": (root / "auth.log").read_text(encoding="utf-8"), "source": "auth.log"},
            headers=self.headers,
        )
        self.client.post(
            "/api/ingest/raw",
            json={
                "raw_logs": (root / "nginx-access.log").read_text(encoding="utf-8"),
                "source": "nginx-access.log",
            },
            headers=self.headers,
        )
        self.client.post(
            "/api/events",
            json={
                "source_ip": "192.0.2.10",
                "event_type": "auth_success",
                "username": "analyst",
                "message": "Baseline login",
                "details": {"scenario": "baseline_activity"},
            },
            headers=self.headers,
        )

    def tearDown(self):
        self.app.config["ENGINE"].dispose()

    def test_patch_alert_status_transitions_and_validation(self):
        alerts = self.client.get("/api/alerts?limit=50").get_json()["alerts"]
        self.assertGreaterEqual(len(alerts), 7)
        target_id = alerts[0]["id"]

        for status in ("investigating", "resolved", "false_positive", "open"):
            resp = self.client.patch(f"/api/alerts/{target_id}", json={"status": status})
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.get_json()["alert"]["status"], status)

        # Invalid status -> 400
        bad = self.client.patch(f"/api/alerts/{target_id}", json={"status": "dismissed"})
        self.assertEqual(bad.status_code, 400)

        # Unknown alert ID -> 404
        missing = self.client.patch("/api/alerts/999999", json={"status": "resolved"})
        self.assertEqual(missing.status_code, 404)

    def test_alert_detail_and_events_ids_return_linked_evidence_in_order(self):
        alerts = self.client.get("/api/alerts?q=SB-R007").get_json()["alerts"]
        self.assertEqual(len(alerts), 1)
        sbr007 = alerts[0]
        self.assertEqual(sbr007["rule_id"], "SB-R007")
        self.assertGreaterEqual(len(sbr007["evidence_event_ids"]), 7)

        detail_resp = self.client.get(f"/api/alerts/{sbr007['id']}")
        self.assertEqual(detail_resp.status_code, 200)
        detail = detail_resp.get_json()
        evidence = detail["evidence_events"]
        self.assertEqual(len(evidence), len(sbr007["evidence_event_ids"]))
        # Chronological order: failures -> auth_success -> privilege_change
        self.assertEqual(evidence[0]["event_type"], "auth_failure")
        self.assertEqual(evidence[-1]["event_type"], "privilege_change")

        # Also test /api/events?ids=...
        ids_csv = ",".join(str(eid) for eid in sbr007["evidence_event_ids"])
        by_ids = self.client.get(f"/api/events?ids={ids_csv}")
        self.assertEqual(by_ids.status_code, 200)
        self.assertEqual(len(by_ids.get_json()["events"]), len(evidence))

    def test_filtered_alerts_events_and_summary_breakdowns(self):
        # Transition one critical alert to investigating and one medium alert to resolved
        crit = self.client.get("/api/alerts?severity=critical").get_json()["alerts"]
        med = self.client.get("/api/alerts?severity=medium").get_json()["alerts"]
        self.assertGreaterEqual(len(crit), 3)
        self.assertGreaterEqual(len(med), 1)

        self.client.patch(f"/api/alerts/{crit[0]['id']}", json={"status": "investigating"})
        self.client.patch(f"/api/alerts/{med[0]['id']}", json={"status": "resolved"})

        inv = self.client.get("/api/alerts?status=investigating").get_json()["alerts"]
        self.assertEqual(len(inv), 1)
        self.assertEqual(inv[0]["id"], crit[0]["id"])

        mitre_q = self.client.get("/api/alerts?q=T1110.003").get_json()["alerts"]
        self.assertEqual(len(mitre_q), 1)
        self.assertEqual(mitre_q[0]["rule_id"], "SB-R006")

        # Filter events by source & event_type
        nginx_events = self.client.get("/api/events?source=nginx-access.log&limit=50").get_json()["events"]
        self.assertEqual(len(nginx_events), 15)
        self.assertTrue(all(ev["source"] == "nginx-access.log" for ev in nginx_events))

        sim_events = self.client.get("/api/events?source=simulator&event_type=auth_success").get_json()["events"]
        self.assertEqual(len(sim_events), 1)
        self.assertEqual(sim_events[0]["username"], "analyst")

        # Verify summary breakdowns
        summary = self.client.get("/api/summary").get_json()
        self.assertEqual(summary["active_rules"], 7)
        self.assertEqual(summary["alerts_by_status"]["investigating"], 1)
        self.assertEqual(summary["alerts_by_status"]["resolved"], 1)
        self.assertGreaterEqual(summary["alerts_by_severity"]["critical"], 3)
        self.assertEqual(summary["events_by_source"]["auth.log"], 15)
        self.assertEqual(summary["events_by_source"]["nginx-access.log"], 15)
        self.assertEqual(summary["events_by_source"]["simulator"], 1)
        self.assertGreaterEqual(summary["ingestion_sources_count"], 3)

    def test_source_filter_finds_historical_raw_replay_behind_many_newer_events(self):
        # Insert a historical 2025 raw_replay event and 600 newer simulator events
        SessionLocal = self.app.config["SESSION_LOCAL"]
        base_now = datetime(2026, 12, 8, 5, 0, 0, tzinfo=timezone.utc)
        with SessionLocal() as session:
            session.add(
                SecurityEvent(
                    created_at=datetime(2025, 12, 10, 12, 0, 0, tzinfo=timezone.utc),
                    source_ip="198.51.100.186",
                    event_type="auth_failure",
                    username="legacy-user",
                    message="Historical replayed SSH failure",
                    details={"source_file": "raw_replay"},
                )
            )
            session.add_all(
                [
                    SecurityEvent(
                        created_at=base_now + timedelta(seconds=i),
                        source_ip="192.0.2.10",
                        event_type="auth_success",
                        username="analyst",
                        message=f"Newer simulator event {i}",
                        details={"scenario": "baseline_activity"},
                    )
                    for i in range(600)
                ]
            )
            session.commit()

        resp = self.client.get("/api/events?source=raw_replay&limit=50")
        self.assertEqual(resp.status_code, 200)
        events = resp.get_json()["events"]
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["source"], "raw_replay")
        self.assertEqual(events[0]["source_ip"], "198.51.100.186")


if __name__ == "__main__":
    unittest.main()
