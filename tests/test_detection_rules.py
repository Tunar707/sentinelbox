"""Unit tests for SentinelBox's 7-rule config-driven detection engine."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from sqlalchemy import create_engine, func, inspect, select, text
from sqlalchemy.orm import Session

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "api"))
from detection import (
    evaluate_event,
    get_rules_catalog,
    load_rules_config,
    looks_like_path_traversal,
    matches_sensitive_endpoint,
)
from models import Base, SecurityAlert, SecurityEvent, ensure_schema

try:
    from app import create_app

    HAS_FLASK = True
except ModuleNotFoundError:
    create_app = None
    HAS_FLASK = False


class HelperRuleTests(unittest.TestCase):
    def test_detects_plain_relative_path(self):
        self.assertTrue(looks_like_path_traversal("/download?file=../../etc/passwd"))

    def test_detects_url_encoded_path(self):
        self.assertTrue(looks_like_path_traversal("/download?file=%2e%2e%2f%2e%2e%2fsecret"))

    def test_detects_double_url_encoded_path(self):
        self.assertTrue(looks_like_path_traversal("/download?file=%252e%252e%252fetc/passwd"))

    def test_detects_backslash_and_trailing_dotdot(self):
        self.assertTrue(looks_like_path_traversal("/files?name=..\\..\\windows\\win.ini"))
        self.assertTrue(looks_like_path_traversal("/api/v1/.."))

    def test_allows_normal_path(self):
        self.assertFalse(looks_like_path_traversal("/assets/logo.svg"))
        self.assertFalse(looks_like_path_traversal("/portal/home"))

    def test_empty_path_is_safe(self):
        self.assertFalse(looks_like_path_traversal(None))
        self.assertFalse(looks_like_path_traversal(""))

    def test_matches_sensitive_endpoints(self):
        targets = ["/.env", "/.git", "/wp-login.php", "/admin/config"]
        self.assertEqual(matches_sensitive_endpoint("/.env", targets), "/.env")
        self.assertEqual(matches_sensitive_endpoint("/.env.production", targets), "/.env")
        self.assertEqual(matches_sensitive_endpoint("/.git/config", targets), "/.git")
        self.assertEqual(matches_sensitive_endpoint("/WP-LOGIN.PHP?action=login", targets), "/wp-login.php")
        self.assertEqual(matches_sensitive_endpoint("/admin/config/", targets), "/admin/config")
        self.assertIsNone(matches_sensitive_endpoint("/portal/home", targets))
        self.assertIsNone(matches_sensitive_endpoint("/admin/dashboard", targets))


class RulesConfigLoadingTests(unittest.TestCase):
    def test_loads_all_seven_rules_with_mitre_ids(self):
        catalog = get_rules_catalog()
        self.assertEqual(len(catalog), 7)
        by_id = {rule["rule_id"]: rule for rule in catalog}
        expected = {
            "SB-R001": ("repeated_authentication_failures", "T1110.001"),
            "SB-R002": ("possible_path_traversal", "T1190"),
            "SB-R003": ("privilege_change_burst", "T1548.003"),
            "SB-R004": ("web_recon_directory_scanning", "T1595.003"),
            "SB-R005": ("successful_login_after_brute_force", "T1078"),
            "SB-R006": ("password_spraying", "T1110.003"),
            "SB-R007": ("post_compromise_privilege_escalation", "T1548"),
        }
        for rule_id, (rule_name, mitre) in expected.items():
            self.assertIn(rule_id, by_id)
            self.assertEqual(by_id[rule_id]["rule_name"], rule_name)
            self.assertEqual(by_id[rule_id]["mitre_technique"], mitre)
            self.assertTrue(by_id[rule_id]["enabled"])

    def test_env_overrides_apply_on_top_of_rules_json(self):
        env = {
            "BRUTE_FORCE_THRESHOLD": "7",
            "WEB_RECON_THRESHOLD": "12",
            "ALERT_DEDUPE_MINUTES": "25",
        }
        with mock.patch.dict(os.environ, env, clear=False):
            cfg = load_rules_config()
            r1 = cfg["rules_by_name"]["repeated_authentication_failures"]
            r4 = cfg["rules_by_name"]["web_recon_directory_scanning"]
            self.assertEqual(r1["parameters"]["threshold"], 7)
            self.assertEqual(r4["parameters"]["distinct_paths_threshold"], 12)
            self.assertEqual(r1["dedupe_minutes"], 25)
            self.assertEqual(r4["dedupe_minutes"], 25)

    def test_custom_rules_json_can_disable_rule_and_tune_threshold(self):
        engine = create_engine("sqlite+pysqlite:///:memory:")
        Base.metadata.create_all(engine)
        base_cfg = load_rules_config()
        raw = {"defaults": base_cfg["defaults"], "rules": base_cfg["rules"]}
        for rule in raw["rules"]:
            if rule["rule_name"] == "possible_path_traversal":
                rule["enabled"] = False
            if rule["rule_name"] == "privilege_change_burst":
                rule["parameters"]["threshold"] = 2

        with tempfile.TemporaryDirectory() as tmpdir:
            custom_path = Path(tmpdir) / "rules.json"
            custom_path.write_text(json.dumps(raw), encoding="utf-8")
            custom_cfg = load_rules_config(custom_path)

        with Session(engine) as session:
            # Disabled SB-R002 should not alert
            ev_trav = SecurityEvent(
                source_ip="203.0.113.10",
                event_type="web_request",
                request_path="/download?file=../../etc/passwd",
                message="traversal test",
                created_at=datetime.now(timezone.utc),
                details={},
            )
            session.add(ev_trav)
            session.flush()
            self.assertEqual(evaluate_event(session, ev_trav, rules_config=custom_cfg), [])

            # Tuned SB-R003 threshold=2 should fire on 2nd privilege_change
            t0 = datetime.now(timezone.utc)
            created_all = []
            for idx in range(2):
                ev_priv = SecurityEvent(
                    source_ip="198.51.100.40",
                    event_type="privilege_change",
                    username="ops",
                    message=f"sudo {idx}",
                    created_at=t0 + timedelta(seconds=idx),
                    details={},
                )
                session.add(ev_priv)
                session.flush()
                created_all = evaluate_event(session, ev_priv, rules_config=custom_cfg)
            self.assertEqual(created_all, ["privilege_change_burst"])
        engine.dispose()


class DatabaseDetectionRuleTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine("sqlite+pysqlite:///:memory:")
        Base.metadata.create_all(self.engine)
        self.session = Session(self.engine)
        self.base_time = datetime(2026, 12, 8, 12, 0, 0, tzinfo=timezone.utc)

    def tearDown(self):
        self.session.close()
        self.engine.dispose()

    def _record(
        self,
        *,
        source_ip: str,
        event_type: str,
        username: str | None = None,
        request_path: str | None = None,
        message: str = "test event",
        details: dict | None = None,
        offset_seconds: int = 0,
    ) -> tuple[SecurityEvent, list[str]]:
        event = SecurityEvent(
            source_ip=source_ip,
            event_type=event_type,
            username=username,
            request_path=request_path,
            message=message,
            created_at=self.base_time + timedelta(seconds=offset_seconds),
            details=details or {},
        )
        self.session.add(event)
        self.session.flush()
        created = evaluate_event(self.session, event)
        self.session.commit()
        return event, created

    # --- SB-R001: Repeated authentication failures ---
    def test_sbr001_threshold_boundary_evidence_and_cooldown(self):
        ids = []
        for idx in range(4):
            ev, alerts = self._record(
                source_ip="198.51.100.23",
                event_type="auth_failure",
                username="admin",
                offset_seconds=idx * 5,
            )
            ids.append(ev.id)
            self.assertEqual(alerts, [])

        ev5, alerts5 = self._record(
            source_ip="198.51.100.23",
            event_type="auth_failure",
            username="admin",
            offset_seconds=25,
        )
        ids.append(ev5.id)
        self.assertEqual(alerts5, ["repeated_authentication_failures"])

        alert = self.session.scalar(select(SecurityAlert))
        self.assertEqual(alert.rule_id, "SB-R001")
        self.assertEqual(alert.mitre_technique, "T1110.001")
        self.assertEqual(alert.severity, "high")
        self.assertEqual(alert.risk_score, 75)
        self.assertEqual(alert.evidence_event_ids, ids)

        # 6th failure inside 10-min cooldown is deduplicated
        _, alerts6 = self._record(
            source_ip="198.51.100.23",
            event_type="auth_failure",
            username="admin",
            offset_seconds=60,
        )
        self.assertEqual(alerts6, [])

        # New burst after cooldown expires (>10 min) creates a new alert
        for idx in range(5):
            _, alerts_later = self._record(
                source_ip="198.51.100.23",
                event_type="auth_failure",
                username="admin",
                offset_seconds=700 + idx * 5,
            )
        self.assertEqual(alerts_later, ["repeated_authentication_failures"])
        total_alerts = self.session.scalar(select(func.count(SecurityAlert.id)))
        self.assertEqual(total_alerts, 2)

    def test_sbr001_window_expiry_ignores_old_failures(self):
        # 4 failures at t=0, then 1 failure 6 minutes later (outside 5-min window)
        for idx in range(4):
            self._record(
                source_ip="198.51.100.24",
                event_type="auth_failure",
                username="admin",
                offset_seconds=idx * 5,
            )
        _, alerts = self._record(
            source_ip="198.51.100.24",
            event_type="auth_failure",
            username="admin",
            offset_seconds=360,
        )
        self.assertEqual(alerts, [])

    # --- SB-R002: Possible path traversal ---
    def test_sbr002_path_traversal_and_double_encoded_evidence(self):
        ev, alerts = self._record(
            source_ip="203.0.113.77",
            event_type="web_request",
            request_path="/download?file=%252e%252e%252fetc/passwd",
        )
        self.assertEqual(alerts, ["possible_path_traversal"])
        alert = self.session.scalar(select(SecurityAlert))
        self.assertEqual(alert.rule_id, "SB-R002")
        self.assertEqual(alert.mitre_technique, "T1190")
        self.assertEqual(alert.severity, "critical")
        self.assertEqual(alert.risk_score, 95)
        self.assertEqual(alert.evidence_event_ids, [ev.id])

    # --- SB-R003: Privilege-change burst ---
    def test_sbr003_privilege_change_burst_boundary_and_evidence(self):
        ids = []
        for idx in range(2):
            ev, alerts = self._record(
                source_ip="192.0.2.50",
                event_type="privilege_change",
                username="ops",
                message=f"sudo command {idx}",
                offset_seconds=idx * 10,
            )
            ids.append(ev.id)
            self.assertEqual(alerts, [])

        ev3, alerts3 = self._record(
            source_ip="192.0.2.50",
            event_type="privilege_change",
            username="ops",
            message="sudo command 3",
            offset_seconds=30,
        )
        ids.append(ev3.id)
        self.assertEqual(alerts3, ["privilege_change_burst"])
        alert = self.session.scalar(select(SecurityAlert))
        self.assertEqual(alert.rule_id, "SB-R003")
        self.assertEqual(alert.mitre_technique, "T1548.003")
        self.assertEqual(alert.severity, "high")
        self.assertEqual(alert.evidence_event_ids, ids)

    # --- SB-R004: Behavioral Web Recon / Directory Scanning ---
    def test_sbr004_distinct_403_404_directory_scanning(self):
        ids = []
        for idx in range(9):
            ev, alerts = self._record(
                source_ip="203.0.113.40",
                event_type="web_request",
                request_path=f"/probe/path-{idx}",
                details={"status_code": 404 if idx % 2 == 0 else 403},
                offset_seconds=idx * 2,
            )
            ids.append(ev.id)
            self.assertEqual(alerts, [])

        ev10, alerts10 = self._record(
            source_ip="203.0.113.40",
            event_type="web_request",
            request_path="/probe/path-9",
            details={"status_code": 404},
            offset_seconds=20,
        )
        ids.append(ev10.id)
        self.assertEqual(alerts10, ["web_recon_directory_scanning"])

        alert = self.session.scalar(select(SecurityAlert))
        self.assertEqual(alert.rule_id, "SB-R004")
        self.assertEqual(alert.mitre_technique, "T1595.003")
        self.assertEqual(alert.severity, "medium")
        self.assertEqual(alert.evidence_event_ids, ids)

    def test_sbr004_ignores_repeated_same_404_path_and_200_requests(self):
        # 12 404s to the exact same path -> only 1 distinct path -> no alert
        for idx in range(12):
            _, alerts = self._record(
                source_ip="203.0.113.41",
                event_type="web_request",
                request_path="/missing-favicon.ico",
                details={"status_code": 404},
                offset_seconds=idx,
            )
            self.assertEqual(alerts, [])

        # 12 distinct 200 OK paths -> no alert
        for idx in range(12):
            _, alerts = self._record(
                source_ip="203.0.113.42",
                event_type="web_request",
                request_path=f"/portal/page-{idx}",
                details={"status_code": 200},
                offset_seconds=idx,
            )
            self.assertEqual(alerts, [])

    def test_sbr004_sensitive_endpoint_probe_triggers_immediately(self):
        ev, alerts = self._record(
            source_ip="203.0.113.43",
            event_type="web_request",
            request_path="/.git/config",
            details={"status_code": 403},
        )
        self.assertEqual(alerts, ["web_recon_directory_scanning"])
        alert = self.session.scalar(select(SecurityAlert))
        self.assertEqual(alert.rule_id, "SB-R004")
        self.assertEqual(alert.risk_score, 80)
        self.assertEqual(alert.evidence_event_ids, [ev.id])

        # Also works without status_code (synthetic probe of /.env)
        ev2, alerts2 = self._record(
            source_ip="203.0.113.44",
            event_type="web_request",
            request_path="/.env",
            details={},
        )
        self.assertEqual(alerts2, ["web_recon_directory_scanning"])
        alert2 = self.session.scalar(
            select(SecurityAlert).where(SecurityAlert.source_ip == "203.0.113.44")
        )
        self.assertEqual(alert2.evidence_event_ids, [ev2.id])

    # --- SB-R005: Successful login after brute force ---
    def test_sbr005_login_after_brute_force_correlation(self):
        # Only 4 failures + success should NOT fire SB-R005
        for idx in range(4):
            self._record(
                source_ip="198.51.100.60",
                event_type="auth_failure",
                username="svc",
                offset_seconds=idx * 5,
            )
        _, no_alert = self._record(
            source_ip="198.51.100.60",
            event_type="auth_success",
            username="svc",
            offset_seconds=30,
        )
        self.assertEqual(no_alert, [])

        # 5 failures + success from another IP SHOULD fire SB-R005 with all 6 evidence IDs
        fail_ids = []
        for idx in range(5):
            ev, _ = self._record(
                source_ip="198.51.100.61",
                event_type="auth_failure",
                username="root",
                offset_seconds=idx * 5,
            )
            fail_ids.append(ev.id)
        login_ev, alerts = self._record(
            source_ip="198.51.100.61",
            event_type="auth_success",
            username="root",
            offset_seconds=40,
        )
        self.assertEqual(alerts, ["successful_login_after_brute_force"])
        alert = self.session.scalar(
            select(SecurityAlert).where(
                SecurityAlert.rule_name == "successful_login_after_brute_force"
            )
        )
        self.assertEqual(alert.rule_id, "SB-R005")
        self.assertEqual(alert.mitre_technique, "T1078")
        self.assertEqual(alert.severity, "critical")
        self.assertEqual(alert.evidence_event_ids, [*fail_ids, login_ev.id])

    # --- SB-R006: Password spraying ---
    def test_sbr006_password_spraying_distinct_users_and_edge_cases(self):
        # Null, empty, and case-duplicate usernames must not inflate distinct user count
        self._record(source_ip="198.51.100.70", event_type="auth_failure", username=None, offset_seconds=1)
        self._record(source_ip="198.51.100.70", event_type="auth_failure", username="   ", offset_seconds=2)

        ev1, a1 = self._record(source_ip="198.51.100.70", event_type="auth_failure", username="Alice", offset_seconds=5)
        ev2, a2 = self._record(source_ip="198.51.100.70", event_type="auth_failure", username="alice", offset_seconds=10)
        ev3, a3 = self._record(source_ip="198.51.100.70", event_type="auth_failure", username="bob", offset_seconds=15)
        ev4, a4 = self._record(source_ip="198.51.100.70", event_type="auth_failure", username="carol", offset_seconds=20)
        self.assertNotIn("password_spraying", a1 + a2 + a3 + a4)

        # 4th distinct username triggers password_spraying
        ev5, a5 = self._record(source_ip="198.51.100.70", event_type="auth_failure", username="dave", offset_seconds=25)
        self.assertIn("password_spraying", a5)

        spray_alert = self.session.scalar(
            select(SecurityAlert).where(SecurityAlert.rule_name == "password_spraying")
        )
        self.assertEqual(spray_alert.rule_id, "SB-R006")
        self.assertEqual(spray_alert.mitre_technique, "T1110.003")
        self.assertEqual(spray_alert.severity, "high")
        self.assertEqual(spray_alert.evidence_event_ids, [ev1.id, ev2.id, ev3.id, ev4.id, ev5.id])

    # --- SB-R007: Post-compromise privilege escalation (multi-stage correlation) ---
    def test_sbr007_benign_login_and_sudo_does_not_alert(self):
        self._record(
            source_ip="192.0.2.15",
            event_type="auth_success",
            username="analyst",
            offset_seconds=0,
        )
        _, alerts = self._record(
            source_ip="127.0.0.1",
            event_type="privilege_change",
            username="analyst",
            message="sudo ls",
            offset_seconds=60,
        )
        self.assertEqual(alerts, [])

    def test_sbr007_multistage_kill_chain_same_username_local_sudo(self):
        fail_ids = []
        for idx in range(5):
            ev, _ = self._record(
                source_ip="198.51.100.88",
                event_type="auth_failure",
                username="deploy",
                offset_seconds=idx * 10,
            )
            fail_ids.append(ev.id)

        login_ev, login_alerts = self._record(
            source_ip="198.51.100.88",
            event_type="auth_success",
            username="deploy",
            offset_seconds=80,
        )
        self.assertIn("successful_login_after_brute_force", login_alerts)

        # Realistic Linux sudo log: local IP 127.0.0.1, same compromised username "deploy"
        priv_ev, priv_alerts = self._record(
            source_ip="127.0.0.1",
            event_type="privilege_change",
            username="deploy",
            message="sudo: deploy : COMMAND=/bin/bash",
            offset_seconds=300,
        )
        self.assertEqual(priv_alerts, ["post_compromise_privilege_escalation"])

        alert = self.session.scalar(
            select(SecurityAlert).where(
                SecurityAlert.rule_name == "post_compromise_privilege_escalation"
            )
        )
        self.assertEqual(alert.rule_id, "SB-R007")
        self.assertEqual(alert.mitre_technique, "T1548")
        self.assertEqual(alert.severity, "critical")
        self.assertGreaterEqual(alert.risk_score, 98)
        # Attributed to the external attacker IP from the SSH login
        self.assertEqual(alert.source_ip, "198.51.100.88")
        for eid in [*fail_ids, login_ev.id, priv_ev.id]:
            self.assertIn(eid, alert.evidence_event_ids)

    def test_sbr007_triggers_after_password_spray_and_respects_20m_window(self):
        for idx, user in enumerate(["u1", "u2", "u3", "u4"]):
            self._record(
                source_ip="198.51.100.91",
                event_type="auth_failure",
                username=user,
                offset_seconds=idx * 5,
            )
        self._record(
            source_ip="198.51.100.91",
            event_type="auth_success",
            username="u4",
            offset_seconds=30,
        )
        # 25 minutes later (> 20-min window) should NOT fire SB-R007
        _, late_alerts = self._record(
            source_ip="198.51.100.91",
            event_type="privilege_change",
            username="u4",
            offset_seconds=30 + 25 * 60,
        )
        self.assertEqual(late_alerts, [])

        # Within 20 minutes from a fresh compromised login DOES fire SB-R007
        self._record(
            source_ip="198.51.100.92",
            event_type="auth_failure",
            username="a",
            offset_seconds=0,
        )
        for idx, user in enumerate(["b", "c", "d"], start=1):
            self._record(
                source_ip="198.51.100.92",
                event_type="auth_failure",
                username=user,
                offset_seconds=idx * 5,
            )
        self._record(
            source_ip="198.51.100.92",
            event_type="auth_success",
            username="d",
            offset_seconds=30,
        )
        _, timely_alerts = self._record(
            source_ip="198.51.100.92",
            event_type="privilege_change",
            username="d",
            offset_seconds=600,
        )
        self.assertEqual(timely_alerts, ["post_compromise_privilege_escalation"])


class SchemaMigrationAndRulesApiTests(unittest.TestCase):
    def test_idempotent_migration_on_legacy_midterm_schema(self):
        engine = create_engine("sqlite+pysqlite:///:memory:")
        with engine.begin() as conn:
            conn.execute(
                text(
                    """
                    CREATE TABLE security_alerts (
                        id INTEGER PRIMARY KEY,
                        created_at DATETIME,
                        rule_name VARCHAR(80),
                        severity VARCHAR(20),
                        source_ip VARCHAR(45),
                        description TEXT,
                        status VARCHAR(20)
                    )
                    """
                )
            )
            conn.execute(
                text(
                    """
                    INSERT INTO security_alerts (id, created_at, rule_name, severity, source_ip, description, status)
                    VALUES (1, '2026-11-01 10:00:00', 'repeated_authentication_failures', 'high', '198.51.100.5', 'legacy alert', 'open')
                    """
                )
            )

        # Run migration twice to confirm idempotency
        ensure_schema(engine)
        ensure_schema(engine)

        cols = {col["name"] for col in inspect(engine).get_columns("security_alerts")}
        for expected_col in ("updated_at", "rule_id", "mitre_technique", "risk_score", "evidence_event_ids"):
            self.assertIn(expected_col, cols)

        with Session(engine) as session:
            legacy = session.scalar(select(SecurityAlert).where(SecurityAlert.id == 1))
            self.assertIsNotNone(legacy)
            self.assertEqual(legacy.rule_id, "SB-R001")
            self.assertEqual(legacy.mitre_technique, "T1110.001")
            self.assertEqual(legacy.risk_score, 75)
            self.assertEqual(legacy.evidence_event_ids, [])
        engine.dispose()

    @unittest.skipUnless(HAS_FLASK, "Flask is not installed in this Python environment")
    def test_rules_endpoint_returns_seven_active_rules(self):
        flask_app = create_app(database_url="sqlite+pysqlite:///:memory:")
        client = flask_app.test_client()
        resp = client.get("/api/rules")
        self.assertEqual(resp.status_code, 200)
        body = resp.get_json()
        self.assertEqual(body["active_count"], 7)
        self.assertEqual(len(body["rules"]), 7)
        flask_app.config["ENGINE"].dispose()


if __name__ == "__main__":
    unittest.main()
