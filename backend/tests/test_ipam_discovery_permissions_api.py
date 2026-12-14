import json
import os
import pathlib
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import main as app_main


class IpamDiscoveryPermissionsApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(app_main.app)

    def setUp(self):
        env_patch = patch.dict(os.environ)
        env_patch.start()
        self.addCleanup(env_patch.stop)
        self._orig_get_session = app_main.Session.get_session
        self._orig_get_settings = app_main.db.get_ipam_discovery_permission_settings
        self._orig_set_settings = app_main.db.set_ipam_discovery_permission_settings
        self._orig_add_audit_log = app_main.db.add_audit_log
        self._orig_get_discovery = app_main.db.get_ipam_discovery_by_id
        self._orig_create_ipam_entry = app_main.db.create_ipam_entry
        self._orig_update_discovery_status = app_main.db.update_discovery_status
        app_main.db.get_ipam_discovery_permission_settings = lambda: {}

        app_main.Session.get_session = staticmethod(
            lambda token: SimpleNamespace(
                analyst_id=1,
                analyst_name="Admin User",
                email="admin@example.com",
                is_admin=True,
                must_change_password=False,
            ) if token == "test-token" else None
        )

    def tearDown(self):
        app_main.Session.get_session = self._orig_get_session
        app_main.db.get_ipam_discovery_permission_settings = self._orig_get_settings
        app_main.db.set_ipam_discovery_permission_settings = self._orig_set_settings
        app_main.db.add_audit_log = self._orig_add_audit_log
        app_main.db.get_ipam_discovery_by_id = self._orig_get_discovery
        app_main.db.create_ipam_entry = self._orig_create_ipam_entry
        app_main.db.update_discovery_status = self._orig_update_discovery_status

    def _auth_cookies(self):
        return {"session_token": "test-token", "csrf_token": "test-csrf"}

    def _csrf_headers(self):
        return {"X-CSRF-Token": "test-csrf"}

    def test_discovery_listing_passes_filters_and_pagination(self):
        page = {"entries": [{"id": 8}], "total": 42, "limit": 10, "offset": 20}
        with patch.object(app_main.db, "get_ipam_discoveries", return_value=page) as query:
            response = self.client.get(
                "/api/ipam/discovery",
                params={
                    "status": "pending", "search": "router", "role": "server",
                    "alerts": "has_alerts", "subnet_text": "10.1", "sort_by": "name",
                    "sort_dir": "desc", "limit": 10, "offset": 20,
                },
                cookies=self._auth_cookies(),
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), page)
        query.assert_called_once_with(
            status="pending", data_source_id=None, subnet=None, limit=10, offset=20,
            search="router", role="server", alerts="has_alerts", subnet_text="10.1",
            sort_by="name", sort_dir="desc",
        )

    def test_discovery_listing_rejects_invalid_query_options(self):
        with patch.object(app_main.db, "get_ipam_discoveries") as query:
            for params in ({"sort_by": "invalid"}, {"alerts": "unknown"}, {"limit": -1},
                           {"offset": -1}, {"subnet": "invalid"}):
                response = self.client.get("/api/ipam/discovery", params=params, cookies=self._auth_cookies())
                self.assertIn(response.status_code, (400, 422))
            query.assert_not_called()

    def test_passive_schedule_requires_admin_in_main_app(self):
        non_admin = SimpleNamespace(
            analyst_id=7, analyst_name="Analyst", email="analyst@example.test",
            is_admin=False, must_change_password=False,
        )
        with patch.object(app_main.Session, "get_session", return_value=non_admin):
            response = self.client.get("/api/admin/ipam/passive-schedule", cookies=self._auth_cookies())
        self.assertEqual(response.status_code, 403)

    def test_accept_requires_version_and_reports_stale_review(self):
        with patch.object(app_main.db, "accept_ipam_discovery") as accept:
            for body in ({}, {"review_version": True}, {"review_version": "1"}):
                response = self.client.post("/api/ipam/discovery/8/accept", json=body,
                                            cookies=self._auth_cookies(), headers=self._csrf_headers())
                self.assertEqual(response.status_code, 400)
            accept.assert_not_called()
            accept.side_effect = app_main.DiscoveryAcceptanceError(409, 'stale_review', 'Refresh')
            response = self.client.post("/api/ipam/discovery/8/accept",
                                        json={"review_version": 1, "network_location": "A"},
                                        cookies=self._auth_cookies(), headers=self._csrf_headers())
        self.assertEqual(response.status_code, 409, response.text)

    def test_bulk_accept_requires_explicit_location(self):
        with patch.object(app_main.db, "get_ipam_discoveries_by_ids") as query:
            response = self.client.post("/api/ipam/discovery/bulk-accept", json={"ids": [8]},
                                        cookies=self._auth_cookies(), headers=self._csrf_headers())
        self.assertEqual(response.status_code, 400, response.text)
        query.assert_not_called()

    def test_bulk_requires_review_version_for_every_id(self):
        with patch.object(app_main.db, "accept_ipam_discovery", return_value={"ipam_entry_id": 9}) as accept:
            response = self.client.post("/api/ipam/discovery/8/accept",
                                        json={"review_version": 3, "network_location": "Site B"},
                                        cookies=self._auth_cookies(), headers=self._csrf_headers())
            self.assertEqual(response.status_code, 200)
            accept.assert_called_once_with(8, 3, "Admin User", {"network_location": "Site B"})
            accept.reset_mock()
            response = self.client.post("/api/ipam/discovery/bulk-accept",
                json={"ids": [8, 9], "network_location": "Site B", "review_versions": {"8": 3}},
                cookies=self._auth_cookies(), headers=self._csrf_headers())
            self.assertEqual(response.status_code, 400)
            accept.assert_not_called()

    def test_bulk_forwards_versions_and_reports_stale_rows(self):
        error = app_main.DiscoveryAcceptanceError(409, 'stale_review', 'Discovery changed')
        with patch.object(app_main.db, "accept_ipam_discovery",
                          side_effect=[{"ipam_entry_id": 11}, error]) as accept:
            response = self.client.post("/api/ipam/discovery/bulk-accept",
                json={"ids": [8, 9], "network_location": "Site B",
                      "review_versions": {"8": 3, "9": 6}},
                cookies=self._auth_cookies(), headers=self._csrf_headers())
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()['created'], 1)
        self.assertEqual(response.json()['errors'][0]['code'], 'stale_review')
        self.assertEqual(accept.call_args_list[0].args, (8, 3, "Admin User", {"network_location": "Site B"}))
        self.assertEqual(accept.call_args_list[1].args, (9, 6, "Admin User", {"network_location": "Site B"}))

    def test_scan_requires_entitlement_before_running_or_auditing(self):
        non_admin = SimpleNamespace(analyst_id=2, analyst_name="Analyst",
                                    email="analyst@example.com", is_admin=False,
                                    must_change_password=False)
        with patch.object(app_main, "get_current_user", return_value=non_admin), \
             patch.object(app_main, "get_ipam_discovery_permissions", return_value=set()), \
             patch.object(app_main, "run_discovery", new_callable=AsyncMock) as scan, \
             patch.object(app_main.db, "add_audit_log") as audit:
            response = self.client.post("/api/ipam/discovery/scan", json={},
                                        cookies=self._auth_cookies(), headers=self._csrf_headers())
        self.assertEqual(response.status_code, 403)
        scan.assert_not_awaited()
        audit.assert_not_called()

    def test_scan_review_requires_manager_for_ad_hoc_and_batch_actions(self):
        non_admin = SimpleNamespace(analyst_id=2, analyst_name="Analyst",
                                    email="analyst@example.test", is_admin=False,
                                    must_change_password=False)
        with patch.object(app_main, "get_current_user", return_value=non_admin), \
             patch.object(app_main, "get_ipam_discovery_permissions", return_value=set()), \
             patch.object(app_main.db, "get_scan_result", return_value={"profile_id": None}) as lookup, \
             patch.object(app_main.ipam_advanced_service, "approve_scan_result") as approve, \
             patch.object(app_main.ipam_advanced_service, "reject_scan_result") as reject, \
             patch.object(app_main.ipam_advanced_service, "batch_review_scan_results") as batch:
            for url, body in (("/api/ipam/scans/results/9/approve", {}),
                              ("/api/ipam/scans/results/9/reject", {}),
                              ("/api/ipam/scans/results/batch-review", {"result_ids": [9], "action": "approve"}),
                              ("/api/ipam/scans/results/batch-review", {"result_ids": [9], "action": "reject"})):
                response = self.client.post(url, json=body, cookies=self._auth_cookies(), headers=self._csrf_headers())
                self.assertEqual(response.status_code, 403, response.text)
            lookup.assert_not_called()
            approve.assert_not_called()
            reject.assert_not_called()
            batch.assert_not_called()

    def test_scan_review_reports_stale_decision_as_conflict(self):
        with patch.object(app_main.db, "get_scan_result", return_value={"profile_id": None}), \
             patch.object(app_main.ipam_advanced_service, "approve_scan_result",
                          side_effect=app_main.ScanReviewStateError("already decided")), \
             patch.object(app_main.ipam_advanced_service, "reject_scan_result",
                          side_effect=app_main.ScanReviewStateError("already decided")):
            for action in ("approve", "reject"):
                response = self.client.post(f"/api/ipam/scans/results/9/{action}", json={},
                                            cookies=self._auth_cookies(), headers=self._csrf_headers())
                self.assertEqual(response.status_code, 409, response.text)

    def test_scan_approval_surfaces_stale_and_unresolved_mac_conflicts(self):
        messages = ("MAC observation conflict has no supported approval resolution; reject or rescan",
                    "Scan inventory snapshot is stale or unavailable; reject or rescan")
        for message in messages:
            with self.subTest(message=message), \
                 patch.object(app_main.db, "get_scan_result", return_value={"profile_id": None}), \
                 patch.object(app_main.ipam_advanced_service.db, "approve_scan_result_identity",
                              side_effect=app_main.ScanReviewStateError(message)):
                response = self.client.post("/api/ipam/scans/results/9/approve", json={},
                                            cookies=self._auth_cookies(), headers=self._csrf_headers())
                self.assertEqual(response.status_code, 409, response.text)
                self.assertEqual(response.json()["detail"], message)

    def test_entitled_manager_can_review_ad_hoc_scan(self):
        manager = SimpleNamespace(analyst_id=2, analyst_name="Manager",
                                  email="manager@example.test", is_admin=False,
                                  must_change_password=False)
        with patch.object(app_main, "get_current_user", return_value=manager), \
             patch.object(app_main, "get_ipam_discovery_permissions", return_value={"ipam_discovery_scan"}), \
             patch.object(app_main.db, "get_scan_result", return_value={"profile_id": None}), \
             patch.object(app_main.ipam_advanced_service, "approve_scan_result", return_value=True) as approve:
            response = self.client.post("/api/ipam/scans/results/9/approve", json={},
                                        cookies=self._auth_cookies(), headers=self._csrf_headers())
        self.assertEqual(response.status_code, 200, response.text)
        approve.assert_called_once_with(9, reviewed_by="Manager", overrides=None)

    def test_batch_review_does_not_report_success_for_failed_rows(self):
        outcome = {"action": "approve", "succeeded": [9], "failed": [10],
                   "succeeded_count": 1, "failed_count": 1}
        with patch.object(app_main.ipam_advanced_service, "batch_review_scan_results", return_value=outcome):
            response = self.client.post("/api/ipam/scans/results/batch-review",
                                        json={"result_ids": [9, 10], "action": "approve"},
                                        cookies=self._auth_cookies(), headers=self._csrf_headers())
        self.assertEqual(response.status_code, 200, response.text)
        self.assertFalse(response.json()["success"])
        self.assertEqual(response.json()["failed"], [10])

    def test_scan_review_feed_exposes_current_mac_and_location(self):
        row = {"id": 9, "job_id": 3, "ipam_entry_id": 8, "method": "netbios",
               "review_status": "pending_review", "current_mac_address": "02:00:00:00:00:01",
               "current_network_location": "Site A", "result_json": {
                   "mac_observation_review_reason": "ip_mac_conflict"}}
        with patch.object(app_main.db, "get_scan_results_all", return_value=[row]):
            response = self.client.get("/api/ipam/scans/results", cookies=self._auth_cookies())
        self.assertEqual(response.status_code, 200, response.text)
        item = response.json()[0]
        self.assertEqual(item["current_fields"]["mac_address"], "02:00:00:00:00:01")
        self.assertEqual(item["current_fields"]["network_location"], "Site A")
        self.assertEqual(item["result"]["mac_observation_review_reason"], "ip_mac_conflict")

    def test_scan_rejects_unauthenticated_user(self):
        response = self.client.post("/api/ipam/discovery/scan", json={})
        self.assertEqual(response.status_code, 401)

    def test_scan_allows_entitled_user(self):
        non_admin = SimpleNamespace(analyst_id=2, analyst_name="Analyst",
                                    email="analyst@example.com", is_admin=False,
                                    must_change_password=False)
        with patch.object(app_main, "get_current_user", return_value=non_admin), \
             patch.object(app_main, "get_ipam_discovery_permissions",
                          return_value={"ipam_discovery_scan"}), \
             patch.object(app_main, "run_discovery", new_callable=AsyncMock,
                          return_value={"discovered": 0, "enriched": 0, "sources": 0}) as scan, \
             patch.object(app_main.db, "add_audit_log") as audit:
            response = self.client.post("/api/ipam/discovery/scan", json={},
                                        cookies=self._auth_cookies(), headers=self._csrf_headers())
        self.assertEqual(response.status_code, 200, response.text)
        scan.assert_awaited_once()
        self.assertEqual(audit.call_args.kwargs["actor_id"], 2)

    def test_scan_write_failure_returns_error_without_audit(self):
        with patch.object(app_main, "run_discovery", new_callable=AsyncMock,
                          side_effect=RuntimeError("persist failed")), \
             patch.object(app_main.db, "add_audit_log") as audit:
            response = self.client.post("/api/ipam/discovery/scan", json={},
                                        cookies=self._auth_cookies(), headers=self._csrf_headers())
        self.assertEqual(response.status_code, 500)
        audit.assert_not_called()

    def test_dhcp_ingest_denies_without_scan_permission(self):
        non_admin = SimpleNamespace(analyst_id=2, analyst_name="Analyst",
                                    email="analyst@example.com", is_admin=False,
                                    must_change_password=False)
        with patch.object(app_main, "get_current_user", return_value=non_admin), \
             patch.object(app_main, "get_ipam_discovery_permissions", return_value=set()), \
             patch.object(app_main, "ingest_dhcp_leases", new_callable=AsyncMock) as ingest, \
             patch.object(app_main.db, "add_audit_log") as audit:
            response = self.client.post("/api/ipam/dhcp/ingest", json={},
                                        cookies=self._auth_cookies(), headers=self._csrf_headers())
        self.assertEqual(response.status_code, 403)
        ingest.assert_not_awaited()
        audit.assert_not_called()

    def test_dhcp_ingest_allows_scan_permission(self):
        non_admin = SimpleNamespace(analyst_id=2, analyst_name="Analyst",
                                    email="analyst@example.com", is_admin=False,
                                    must_change_password=False)
        with patch.object(app_main, "get_current_user", return_value=non_admin), \
             patch.object(app_main, "get_ipam_discovery_permissions",
                          return_value={"ipam_discovery_scan"}), \
             patch.object(app_main, "ingest_dhcp_leases", new_callable=AsyncMock,
                          return_value={"leases_found": 0}) as ingest, \
             patch.object(app_main.db, "add_audit_log"):
            response = self.client.post("/api/ipam/dhcp/ingest", json={},
                                        cookies=self._auth_cookies(), headers=self._csrf_headers())
        self.assertEqual(response.status_code, 200, response.text)
        ingest.assert_awaited_once()

    def test_dhcp_write_failure_returns_error_without_audit(self):
        with patch.object(app_main, "ingest_dhcp_leases", new_callable=AsyncMock,
                          side_effect=RuntimeError("persist failed")), \
             patch.object(app_main.db, "add_audit_log") as audit:
            response = self.client.post("/api/ipam/dhcp/ingest", json={},
                                        cookies=self._auth_cookies(), headers=self._csrf_headers())
        self.assertEqual(response.status_code, 500)
        audit.assert_not_called()

    def test_discovery_stats_failure_returns_error(self):
        with patch.object(app_main.db, "get_discovery_stats",
                          side_effect=RuntimeError("synthetic stats failure")):
            response = self.client.get("/api/ipam/discovery/stats", cookies=self._auth_cookies())
        self.assertEqual(response.status_code, 500)

    def test_get_config_prefers_db_settings_over_env(self):
        patcher = patch.dict(os.environ, {app_main.ROLE_ENV_KEY: json.dumps({"analyst": ["ipam_discovery_scan"]})})
        patcher.start()
        self.addCleanup(patcher.stop)

        app_main.db.get_ipam_discovery_permission_settings = lambda: {
            app_main.ROLE_DB_KEY: json.dumps({"analyst": ["ipam_discovery_accept"]}),
            app_main.TEAM_DB_KEY: json.dumps({"soc": ["ipam_discovery_dismiss"]}),
            app_main.USER_DB_KEY: json.dumps({"1": ["ipam_discovery_bulk"]}),
        }

        response = self.client.get(
            "/api/admin/ipam/discovery-permissions",
            cookies=self._auth_cookies(),
        )
        self.assertEqual(response.status_code, 200)
        payload = response.json()
        self.assertEqual(payload["role_permissions"], {"analyst": ["ipam_discovery_accept"]})
        self.assertEqual(payload["team_permissions"], {"soc": ["ipam_discovery_dismiss"]})
        self.assertEqual(payload["user_permissions"], {"1": ["ipam_discovery_bulk"]})
        self.assertIn("source_db_keys", payload)

    def test_put_config_persists_settings_and_returns_success(self):
        calls = {"args": None, "audit": None}

        def _set_settings(role_permissions_json, team_permissions_json, user_permissions_json, updated_by=None):
            calls["args"] = {
                "role": role_permissions_json,
                "team": team_permissions_json,
                "user": user_permissions_json,
                "updated_by": updated_by,
            }
            return True

        def _add_audit_log(**kwargs):
            calls["audit"] = kwargs

        app_main.db.set_ipam_discovery_permission_settings = _set_settings
        app_main.db.add_audit_log = _add_audit_log

        body = {
            "role_permissions": {"analyst": ["ipam_discovery_accept"]},
            "team_permissions": {"soc": ["ipam_discovery_dismiss"]},
            "user_permissions": {"2": ["ipam_discovery_reenrich"]},
        }

        response = self.client.put(
            "/api/admin/ipam/discovery-permissions",
            json=body,
            cookies=self._auth_cookies(),
            headers=self._csrf_headers(),
        )

        self.assertEqual(response.status_code, 200)
        payload = response.json()
        self.assertTrue(payload["success"])
        self.assertEqual(payload["role_permissions"], {"analyst": ["ipam_discovery_accept"]})
        self.assertEqual(payload["team_permissions"], {"soc": ["ipam_discovery_dismiss"]})
        self.assertEqual(payload["user_permissions"], {"2": ["ipam_discovery_reenrich"]})

        self.assertIsNotNone(calls["args"])
        self.assertEqual(calls["args"]["updated_by"], "admin@example.com")
        self.assertEqual(
            json.loads(calls["args"]["role"]),
            {"analyst": ["ipam_discovery_accept"]},
        )
        self.assertEqual(
            json.loads(calls["args"]["team"]),
            {"soc": ["ipam_discovery_dismiss"]},
        )
        self.assertEqual(
            json.loads(calls["args"]["user"]),
            {"2": ["ipam_discovery_reenrich"]},
        )
        self.assertIsNotNone(calls["audit"])

    def test_put_config_rejects_invalid_operation(self):
        called = {"set": False}

        def _set_settings(*args, **kwargs):
            called["set"] = True
            return True

        app_main.db.set_ipam_discovery_permission_settings = _set_settings

        response = self.client.put(
            "/api/admin/ipam/discovery-permissions",
            json={
                "role_permissions": {"analyst": ["bad_permission"]},
                "team_permissions": {},
                "user_permissions": {},
            },
            cookies=self._auth_cookies(),
            headers=self._csrf_headers(),
        )

        self.assertEqual(response.status_code, 400)
        self.assertFalse(called["set"])

    def test_accept_discovery_treats_blank_vlan_and_mac_as_omitted(self):
        with patch.object(app_main.db, "accept_ipam_discovery",
                          return_value={"ipam_entry_id": 42}) as accept:
            response = self.client.post(
                "/api/ipam/discovery/6360/accept",
                json={"review_version": 1, "network": "172.30.0.20",
                      "network_location": "Langnet", "device_type": "Printer",
                      "vlan": "", "mac_address": ""},
                cookies=self._auth_cookies(), headers=self._csrf_headers())
        self.assertEqual(response.status_code, 200, response.text)
        overrides = accept.call_args.args[3]
        self.assertNotIn("vlan", overrides)
        self.assertNotIn("mac_address", overrides)


if __name__ == "__main__":
    unittest.main()
