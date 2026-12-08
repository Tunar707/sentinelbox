"""Unit tests for Linux auth.log / Nginx log parsing, /api/ingest/raw, and X-API-Key auth."""

from __future__ import annotations

import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "api"))
from log_parser import (
    parse_auth_log_line,
    parse_log_line,
    parse_log_lines,
    parse_nginx_access_line,
    parse_syslog_timestamp,
)

try:
    from app import create_app

    HAS_FLASK = True
except ModuleNotFoundError:
    create_app = None
    HAS_FLASK = False


class LogParserTests(unittest.TestCase):
    def test_parses_bsd_syslog_and_iso_timestamps_with_year_wrap(self):
        ref = datetime(2026, 12, 8, 5, 0, 0, tzinfo=timezone.utc)
        ts_bsd = parse_syslog_timestamp("Dec  8 02:15:01", reference_time=ref)
        self.assertEqual(ts_bsd, datetime(2026, 12, 8, 2, 15, 1, tzinfo=timezone.utc))

        ts_iso = parse_syslog_timestamp("2026-12-08T02:15:01Z", reference_time=ref)
        self.assertEqual(ts_iso, datetime(2026, 12, 8, 2, 15, 1, tzinfo=timezone.utc))

        # Dec 31 parsed on Jan 1 should roll back to previous year
        jan_ref = datetime(2027, 1, 1, 0, 5, 0, tzinfo=timezone.utc)
        ts_wrap = parse_syslog_timestamp("Dec 31 23:55:00", reference_time=jan_ref)
        self.assertEqual(ts_wrap, datetime(2026, 12, 31, 23, 55, 0, tzinfo=timezone.utc))

    def test_parses_ssh_failed_accepted_and_sudo_lines(self):
        ref = datetime(2026, 12, 8, 5, 0, 0, tzinfo=timezone.utc)
        failed = parse_auth_log_line(
            "Dec  8 01:10:02 lab sshd[4201]: Failed password for invalid user alice from 198.51.100.45 port 54101 ssh2",
            reference_time=ref,
        )
        self.assertIsNotNone(failed)
        self.assertEqual(failed["event_type"], "auth_failure")
        self.assertEqual(failed["source_ip"], "198.51.100.45")
        self.assertEqual(failed["username"], "alice")
        self.assertTrue(failed["details"]["invalid_user"])

        accepted = parse_auth_log_line(
            "2026-12-08T01:10:41Z lab sshd[4206]: Accepted password for deploy from 198.51.100.45 port 54106 ssh2",
            reference_time=ref,
        )
        self.assertIsNotNone(accepted)
        self.assertEqual(accepted["event_type"], "auth_success")
        self.assertEqual(accepted["username"], "deploy")

        sudo_ev = parse_auth_log_line(
            "Dec  8 01:12:05 lab sudo:   deploy : TTY=pts/1 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/sh",
            reference_time=ref,
        )
        self.assertIsNotNone(sudo_ev)
        self.assertEqual(sudo_ev["event_type"], "privilege_change")
        self.assertEqual(sudo_ev["source_ip"], "127.0.0.1")
        self.assertEqual(sudo_ev["username"], "deploy")
        self.assertEqual(sudo_ev["details"]["target_user"], "root")
        self.assertEqual(sudo_ev["details"]["command"], "/bin/sh")

    def test_parses_nginx_access_line(self):
        ev = parse_nginx_access_line(
            '203.0.113.55 - - [08/Dec/2026:01:20:01 +0000] "GET /backup.zip HTTP/1.1" 404 153 "-" "gobuster/3.6"'
        )
        self.assertIsNotNone(ev)
        self.assertEqual(ev["event_type"], "web_request")
        self.assertEqual(ev["source_ip"], "203.0.113.55")
        self.assertIsNone(ev["username"])
        self.assertEqual(ev["request_path"], "/backup.zip")
        self.assertEqual(ev["details"]["status_code"], 404)
        self.assertEqual(ev["details"]["method"], "GET")
        self.assertEqual(ev["created_at"], "2026-12-08T01:20:01+00:00")

    def test_sample_logs_parse_cleanly_in_auto_mode(self):
        root = Path(__file__).resolve().parents[1] / "sample-logs"
        auth_lines = (root / "auth.log").read_text(encoding="utf-8").splitlines()
        nginx_lines = (root / "nginx-access.log").read_text(encoding="utf-8").splitlines()

        auth_events, auth_skipped = parse_log_lines(auth_lines, log_format="auto")
        nginx_events, nginx_skipped = parse_log_lines(nginx_lines, log_format="auto")

        self.assertEqual(auth_skipped, [])
        self.assertEqual(nginx_skipped, [])
        self.assertGreaterEqual(len(auth_events), 14)
        self.assertGreaterEqual(len(nginx_events), 14)
        self.assertIsNone(parse_log_line("# comment line"))
        self.assertIsNone(parse_log_line("unrecognized random text"))


@unittest.skipUnless(HAS_FLASK, "Flask is not installed in this Python environment")
class IngestionApiAuthAndRawTests(unittest.TestCase):
    def setUp(self):
        self.api_key = "unit-test-ingestion-key-123"
        self.app = create_app(
            database_url="sqlite+pysqlite:///:memory:",
            ingestion_api_key=self.api_key,
        )
        self.client = self.app.test_client()

    def tearDown(self):
        self.app.config["ENGINE"].dispose()

    def test_post_events_requires_valid_api_key(self):
        payload = {
            "source_ip": "192.0.2.10",
            "event_type": "auth_success",
            "username": "analyst",
            "message": "auth test",
        }
        # Missing key -> 401
        r_missing = self.client.post("/api/events", json=payload)
        self.assertEqual(r_missing.status_code, 401)

        # Wrong key -> 401
        r_wrong = self.client.post(
            "/api/events", json=payload, headers={"X-API-Key": "wrong-key"}
        )
        self.assertEqual(r_wrong.status_code, 401)

        # Valid key -> 201
        r_ok = self.client.post(
            "/api/events", json=payload, headers={"X-API-Key": self.api_key}
        )
        self.assertEqual(r_ok.status_code, 201)
        self.assertEqual(r_ok.get_json()["event"]["source_ip"], "192.0.2.10")

    def test_raw_ingest_requires_api_key_and_triggers_kill_chain_and_web_rules(self):
        root = Path(__file__).resolve().parents[1] / "sample-logs"
        auth_text = (root / "auth.log").read_text(encoding="utf-8")
        nginx_text = (root / "nginx-access.log").read_text(encoding="utf-8")

        # Unauthenticated -> 401
        unauth = self.client.post("/api/ingest/raw", json={"raw_logs": auth_text})
        self.assertEqual(unauth.status_code, 401)

        # Authenticated auth.log replay -> triggers SB-R001, SB-R005, SB-R007, SB-R003, SB-R006
        r_auth = self.client.post(
            "/api/ingest/raw",
            json={"raw_logs": auth_text, "format": "auth_log", "source": "sample-auth"},
            headers={"X-API-Key": self.api_key},
        )
        self.assertEqual(r_auth.status_code, 201)
        body_auth = r_auth.get_json()
        self.assertEqual(body_auth["skipped_count"], 0)
        for expected_rule in (
            "repeated_authentication_failures",
            "successful_login_after_brute_force",
            "post_compromise_privilege_escalation",
            "privilege_change_burst",
            "password_spraying",
        ):
            self.assertIn(expected_rule, body_auth["alerts_created"])

        # Authenticated nginx-access.log replay -> triggers SB-R004 (dir scan + sensitive probe) and SB-R002
        r_nginx = self.client.post(
            "/api/ingest/raw",
            json={"raw_logs": nginx_text, "format": "nginx", "source": "sample-nginx"},
            headers={"X-API-Key": self.api_key},
        )
        self.assertEqual(r_nginx.status_code, 201)
        body_nginx = r_nginx.get_json()
        self.assertEqual(body_nginx["skipped_count"], 0)
        self.assertIn("web_recon_directory_scanning", body_nginx["alerts_created"])
        self.assertIn("possible_path_traversal", body_nginx["alerts_created"])

        # Read-only GET endpoints remain accessible without X-API-Key
        alerts_resp = self.client.get("/api/alerts?limit=50")
        self.assertEqual(alerts_resp.status_code, 200)
        alerts = alerts_resp.get_json()["alerts"]
        rule_ids = {a["rule_id"] for a in alerts}
        self.assertEqual(
            rule_ids,
            {"SB-R001", "SB-R002", "SB-R003", "SB-R004", "SB-R005", "SB-R006", "SB-R007"},
        )


if __name__ == "__main__":
    unittest.main()
