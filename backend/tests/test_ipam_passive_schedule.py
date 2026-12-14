import pathlib
import sys
import unittest
from datetime import datetime
from types import SimpleNamespace

from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from ipam_passive_schedule_routes import build_ipam_passive_schedule_router


class Cursor:
    def __init__(self, conn):
        self.conn = conn

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def execute(self, sql, params=None):
        self.conn.statements.append((sql, params))
        if self.conn.fail_audit and "INSERT INTO audit_log" in sql:
            raise RuntimeError("synthetic audit failure")

    def fetchone(self):
        sql = self.conn.statements[-1][0]
        if "SELECT approved_scopes" in sql:
            return {"approved_scopes": self.conn.approved_scopes}
        if "SELECT" in sql:
            return None
        return dict(enabled=True, interval_minutes=60, time_range="7d",
                    scan_level="balanced", next_run_at=None, updated_at=None,
                    updated_by="admin@example.test")

    def fetchall(self):
        sql = self.conn.statements[-1][0]
        if "FROM external_data_sources" in sql and "id=ANY" in sql:
            ids = self.conn.statements[-1][1][0]
            return [
                {"id": source_id, "created_at": datetime(2026, 12, 1),
                 "name": f"synthetic-{source_id}", "enabled": True,
                 "source_type": "elasticsearch"}
                for source_id in ids if source_id == 1
            ]
        return []


class Connection:
    def __init__(self):
        self.statements = []
        self.commits = 0
        self.rollbacks = 0
        self.fail_audit = False
        self.approved_scopes = []

    def cursor(self, **kwargs):
        return Cursor(self)

    def commit(self):
        self.commits += 1

    def rollback(self):
        self.rollbacks += 1


class ScheduleTests(unittest.TestCase):
    def setUp(self):
        self.conn = Connection()
        db = SimpleNamespace(get_connection=lambda: self.conn, return_connection=lambda conn: None)
        self.admin = SimpleNamespace(analyst_id=7, analyst_name="Admin", email="admin@example.test")

        def require_admin():
            return self.admin

        self.dependency = require_admin
        self.app = FastAPI()
        self.app.include_router(build_ipam_passive_schedule_router(db, require_admin))
        self.client = TestClient(self.app)
        self.url = "/api/admin/ipam/passive-schedule"
        self.scopes_url = self.url + "/scopes"
        self.body = dict(enabled=True, interval_minutes=60, time_range="7d", scan_level="balanced")
        self.scope_body = {"sources": [{"source_id": 1, "cidrs": ["10.1.2.3/24", "2001:db8::/32"]}]}

    def test_default_is_off(self):
        response = self.client.get(self.url)
        self.assertEqual(response.status_code, 200)
        self.assertFalse(response.json()["enabled"])
        self.assertEqual(response.json()["approved_scopes"], [])
        self.assertEqual(self.conn.commits, 0)

    def test_admin_dependency_applies_to_all_routes(self):
        def reject():
            raise HTTPException(403, "Admin required")
        self.app.dependency_overrides[self.dependency] = reject
        for method, path in [("get", self.url), ("put", self.url), ("get", self.url + "/history"),
                             ("get", self.url + "/health"), ("put", self.url + "/health"),
                             ("get", self.scopes_url), ("put", self.scopes_url)]:
            body = self.scope_body if path == self.scopes_url else self.body
            response = getattr(self.client, method)(path, **({"json": body} if method == "put" else {}))
            self.assertEqual(response.status_code, 403)
        self.assertFalse(self.conn.statements)

    def test_validation_rejects_bad_inputs(self):
        for changes in ({"enabled": "true"}, {"interval_minutes": 14}, {"interval_minutes": 10081},
                        {"time_range": "0d"}, {"scan_level": "active"}, {"extra": True}):
            self.assertEqual(self.client.put(self.url, json={**self.body, **changes}).status_code, 422)
        self.assertFalse(self.conn.statements)

    def test_update_and_audit_commit_together(self):
        response = self.client.put(self.url, json=self.body)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.conn.commits, 1)
        self.assertEqual(len(self.conn.statements), 2)
        self.assertEqual(self.conn.statements[1][1][:3], (7, "Admin", "admin@example.test"))

    def test_scopes_require_admin_approval_and_canonicalize_networks(self):
        response = self.client.put(self.scopes_url, json=self.scope_body)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["sources"], [
            {"source_id": 1, "cidrs": ["10.1.2.0/24", "2001:db8::/32"]}
        ])
        self.assertEqual(self.conn.commits, 1)
        self.assertEqual(len(self.conn.statements), 3)
        self.assertIn("approved_scopes", self.conn.statements[1][0])
        self.assertEqual(self.conn.statements[2][1][:3], (7, "Admin", "admin@example.test"))

    def test_scope_read_reports_source_identity_and_active_status(self):
        created_at = datetime(2026, 12, 1)
        self.conn.approved_scopes = [{
            "source_id": 1, "source_created_at": created_at.isoformat(),
            "cidrs": ["192.0.2.0/24"],
        }]
        response = self.client.get(self.scopes_url)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"sources": [{
            "source_id": 1, "source_name": "synthetic-1",
            "active": True, "cidrs": ["192.0.2.0/24"],
        }]})

    def test_scope_validation_and_enabled_elasticsearch_source_requirement(self):
        invalid = (
            {"sources": [{"source_id": 1, "cidrs": ["192.0.2.1"]}]},
            {"sources": [{"source_id": 1, "cidrs": ["bad/24"]}]},
            {"sources": [{"source_id": 1, "cidrs": ["::ffff:192.0.2.0/120"]}]},
            {"sources": [{"source_id": 1, "cidrs": ["192.0.2.0/24", "192.0.2.1/24"]}]},
            {"sources": [{"source_id": 1, "cidrs": ["192.0.2.0/24"]},
                         {"source_id": 1, "cidrs": ["198.51.100.0/24"]}]},
            {"sources": [{"source_id": True, "cidrs": ["192.0.2.0/24"]}]},
        )
        for body in invalid:
            self.assertEqual(self.client.put(self.scopes_url, json=body).status_code, 422)
        response = self.client.put(self.scopes_url, json={
            "sources": [{"source_id": 99, "cidrs": ["192.0.2.0/24"]}]
        })
        self.assertEqual(response.status_code, 422)
        self.assertFalse(self.conn.commits)

    def test_scope_audit_failure_rolls_back_approval(self):
        self.conn.fail_audit = True
        response = self.client.put(self.scopes_url, json=self.scope_body)
        self.assertEqual(response.status_code, 500)
        self.assertEqual(self.conn.commits, 0)
        self.assertEqual(self.conn.rollbacks, 1)

    def test_audit_failure_rolls_back_update(self):
        self.conn.fail_audit = True
        self.assertEqual(self.client.put(self.url, json=self.body).status_code, 500)
        self.assertEqual(self.conn.commits, 0)
        self.assertEqual(self.conn.rollbacks, 1)

    def test_history_limit_is_bounded(self):
        self.assertEqual(self.client.get(self.url + "/history?limit=201").status_code, 422)
        self.assertEqual(self.client.get(self.url + "/history?limit=5").json(), {"history": []})

    def test_health_defaults_and_validation(self):
        response = self.client.get(self.url + "/health")
        self.assertEqual(response.json(), {"enabled": False, "stale_after_minutes": 2880, "sources": []})
        for value in (14, 525601, "30", True):
            self.assertEqual(self.client.put(self.url + "/health",
                                             json={"stale_after_minutes": value}).status_code, 422)

    def test_health_update_audit_failure_rolls_back(self):
        self.conn.fail_audit = True
        response = self.client.put(self.url + "/health", json={"stale_after_minutes": 60})
        self.assertEqual(response.status_code, 500)
        self.assertEqual(self.conn.commits, 0)
        self.assertEqual(self.conn.rollbacks, 1)


if __name__ == "__main__":
    unittest.main()
