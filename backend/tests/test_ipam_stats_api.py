"""Regression: /api/ipam/stats must serialize PostgreSQL NUMERIC coverage rates.

Runs against the real database, like the other IPAM integration suites.
"""

import asyncio
import json
import pathlib
import sys
import unittest
import uuid
from types import SimpleNamespace

from fastapi.testclient import TestClient

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import main as app_main


class IpamStatsApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(app_main.app)
        cls.entry_id = app_main.db.create_ipam_entry(
            network="198.51.100.77",
            network_location=f"stats-test-{uuid.uuid4().hex[:8]}",
            system_name="stats-test-host",
            has_elastic=True,
            analyst_name="stats-test",
        )

    @classmethod
    def tearDownClass(cls):
        if cls.entry_id:
            app_main.db.delete_ipam_entry(cls.entry_id)

    def setUp(self):
        self.assertIsNotNone(self.entry_id, "could not create the scratch IPAM host")
        self._orig_get_session = app_main.Session.get_session
        app_main.Session.get_session = staticmethod(
            lambda token: SimpleNamespace(
                analyst_id=1,
                analyst_name="Stats Tester",
                email="stats@example.com",
                is_admin=False,
                must_change_password=False,
            ) if token == "test-token" else None
        )

    def tearDown(self):
        app_main.Session.get_session = self._orig_get_session

    def test_stats_with_populated_inventory_returns_numeric_coverage(self):
        response = self.client.get("/api/ipam/stats", cookies={"session_token": "test-token"})

        self.assertEqual(response.status_code, 200, response.text)
        stats = response.json()
        self.assertGreaterEqual(stats["host_count"], 1)
        for key in ("elastic_pct", "hx_pct", "sysmon_pct", "vuln_scan_pct", "ktc_pct"):
            self.assertIsInstance(stats[key], (int, float), key)
        self.assertGreater(stats["elastic_pct"], 0)

    def test_client_error_wrapped_by_a_broad_except_is_not_reported_as_500(self):
        request = SimpleNamespace(
            state=SimpleNamespace(request_id="t"), method="GET", url=SimpleNamespace(path="/api/x"),
        )
        try:
            try:
                raise app_main.HTTPException(status_code=404, detail="No inventory")
            except Exception as e:
                raise app_main.HTTPException(status_code=500, detail=str(e))
        except app_main.HTTPException as wrapped:
            response = asyncio.run(app_main.http_exception_handler(request, wrapped))

        self.assertEqual(response.status_code, 404)
        self.assertEqual(json.loads(response.body)["detail"], "No inventory")


if __name__ == "__main__":
    unittest.main()
