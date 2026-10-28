import json
import os
import pathlib
import sys
import unittest
from types import SimpleNamespace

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
        self._orig_get_session = app_main.Session.get_session
        self._orig_get_settings = app_main.db.get_ipam_discovery_permission_settings
        self._orig_set_settings = app_main.db.set_ipam_discovery_permission_settings
        self._orig_add_audit_log = app_main.db.add_audit_log
        self._orig_get_discovery = app_main.db.get_ipam_discovery_by_id
        self._orig_create_ipam_entry = app_main.db.create_ipam_entry
        self._orig_update_discovery_status = app_main.db.update_discovery_status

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

    def test_get_config_prefers_db_settings_over_env(self):
        os.environ[app_main.ROLE_ENV_KEY] = json.dumps({"analyst": ["ipam_discovery_scan"]})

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
        created = {}
        app_main.db.get_ipam_discovery_by_id = lambda discovery_id: {
            "id": discovery_id,
            "ip_address": "172.30.0.20",
            "status": "pending",
            "suggested_fields": {},
            "enrichment": {},
        }

        def _create_ipam_entry(**kwargs):
            created.update(kwargs)
            return 42

        app_main.db.create_ipam_entry = _create_ipam_entry
        app_main.db.update_discovery_status = lambda *args, **kwargs: True

        response = self.client.post(
            "/api/ipam/discovery/6360/accept",
            json={
                "network": "172.30.0.20",
                "network_location": "Langnet",
                "device_type": "Printer",
                "vlan": "",
                "mac_address": "",
            },
            cookies=self._auth_cookies(),
            headers=self._csrf_headers(),
        )

        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(created["vlan"], None)
        self.assertEqual(created["mac_address"], None)


if __name__ == "__main__":
    unittest.main()
