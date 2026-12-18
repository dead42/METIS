"""Mocked routing checks: no scanner, source, or database is contacted."""

import asyncio
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ipam_workspace_discovery_routes import build_ipam_workspace_discovery_router


class WorkspaceDiscoveryRoutesTests(unittest.TestCase):
    def setUp(self):
        self.user = SimpleNamespace(analyst_id=7, analyst_name="Actor", email="actor@example.invalid")
        self.permitted = True
        self.permission_calls = []
        self.db = object()
        self.sources = object()

        def require_auth(request: Request):
            if request.headers.get("authorization") != "test":
                raise HTTPException(401, "Not authenticated")
            return self.user

        def permission(user, operation):
            self.permission_calls.append((user.analyst_id, operation))
            if not self.permitted:
                raise HTTPException(403, "Missing permission")

        app = FastAPI()
        app.include_router(build_ipam_workspace_discovery_router(self.db, self.sources, require_auth, permission))
        self.client = TestClient(app, headers={"authorization": "test"})
        self.addCleanup(self.client.close)
        self.prefix = "/api/ipam/workspaces/5"

    def test_auth_and_scan_permission_are_rechecked_for_every_write(self):
        routes = [
            ("/scans", {"entry_ids": [1], "ports": [443]}),
            ("/scans/8/targets/9/collect", {}),
            ("/discovery/runs", {"source_id": 1, "scope_entry_ids": [1]}),
        ]
        with patch("ipam_workspace_discovery_routes.create_workspace_scan") as create, \
             patch("ipam_workspace_discovery_routes.collect_workspace_scan_target") as active, \
             patch("ipam_workspace_discovery_routes.collect_workspace_passive", new_callable=AsyncMock) as passive:
            for path, body in routes:
                self.assertEqual(self.client.post(self.prefix + path, json=body,
                                                  headers={"authorization": ""}).status_code, 401)
            self.permitted = False
            for path, body in routes:
                self.assertEqual(self.client.post(self.prefix + path, json=body).status_code, 403)
            self.assertEqual(self.permission_calls, [(7, "ipam_discovery_scan")] * 3)
            create.assert_not_called()
            active.assert_not_called()
            passive.assert_not_awaited()

    def test_create_collect_and_read_keep_explicit_scope_and_actor(self):
        expected_actor = {"id": 7, "name": "Actor", "email": "actor@example.invalid"}
        with patch("ipam_workspace_discovery_routes.create_workspace_scan", return_value=31) as create, \
             patch("ipam_workspace_discovery_routes.collect_workspace_scan_target",
                   return_value={"method": "tcp_connect", "ports": []}) as collect, \
             patch("ipam_workspace_discovery_routes.get_workspace_scan",
                   return_value={"id": 31, "origin_mission_id": 5, "targets": []}) as read:
            response = self.client.post(self.prefix + "/scans", json={"entry_ids": [3], "ports": [443]})
            self.assertEqual(response.json(), {"mission_id": 5, "job_id": 31, "status": "queued"})
            create.assert_called_once_with(self.db, 5, expected_actor, [3], [443])
            response = self.client.post(self.prefix + "/scans/31/targets/40/collect", json={"timeout": 1.5})
            self.assertEqual(response.json()["target_id"], 40)
            collect.assert_called_once_with(self.db, 5, 31, 40, expected_actor, timeout=1.5)
            self.user.analyst_id = 8
            response = self.client.get(self.prefix + "/scans/31")
            self.assertEqual(response.json()["origin_mission_id"], 5)
            read.assert_called_once_with(self.db, 5, 31, 8)

    def test_passive_run_delegates_collection_and_workspace_reads(self):
        result = {"run_id": 44, "mission_id": 5, "source_id": 9,
                  "completeness": "partial", "observation_count": 1}
        with patch("ipam_workspace_discovery_routes.collect_workspace_passive",
                   new_callable=AsyncMock, return_value=result) as collect, \
             patch("ipam_workspace_discovery_routes.get_workspace_passive_run",
                   return_value={"id": 44, "origin_mission_id": 5, "observations": []}) as read:
            response = self.client.post(self.prefix + "/discovery/runs", json={
                "source_id": 9, "scope_entry_ids": [3, 4], "time_range": "7d"})
            self.assertEqual(response.json(), result)
            collect.assert_awaited_once_with(self.db, self.sources, 5,
                {"id": 7, "name": "Actor", "email": "actor@example.invalid"}, 9, [3, 4], time_range="7d")
            self.assertEqual(self.client.get(self.prefix + "/discovery/runs/44").status_code, 200)
            read.assert_called_once_with(self.db, 5, 44, 7)
            read.return_value = None
            self.assertEqual(self.client.get(self.prefix + "/discovery/runs/44").status_code, 404)

    def test_validation_rejects_unscoped_or_untrusted_inputs(self):
        with patch("ipam_workspace_discovery_routes.create_workspace_scan") as create, \
             patch("ipam_workspace_discovery_routes.collect_workspace_passive", new_callable=AsyncMock) as passive, \
             patch("ipam_workspace_discovery_routes.collect_workspace_scan_target") as active:
            invalid = [
                (self.prefix + "/scans", {"entry_ids": [1, 1], "ports": [443]}),
                (self.prefix + "/scans", {"entry_ids": [True], "ports": [443]}),
                (self.prefix + "/scans", {"entry_ids": [1], "ports": [0]}),
                (self.prefix + "/scans", {"entry_ids": [1], "ports": [443], "mission_id": 6}),
                (self.prefix + "/scans/1/targets/2/collect", {"timeout": 0.01}),
                (self.prefix + "/scans/1/targets/2/collect", {"timeout": True}),
                (self.prefix + "/discovery/runs", {"source_id": 9, "scope_entry_ids": [3, 3]}),
                (self.prefix + "/discovery/runs", {"source_id": 9, "scope_entry_ids": [3], "time_range": "all"}),
                ("/api/ipam/workspaces/0/scans", {"entry_ids": [1], "ports": [443]}),
            ]
            for url, body in invalid:
                with self.subTest(url=url, body=body):
                    self.assertEqual(self.client.post(url, json=body).status_code, 422)
            create.assert_not_called()
            active.assert_not_called()
            passive.assert_not_awaited()

    def test_failures_never_return_success_or_expose_internal_errors(self):
        with patch("ipam_workspace_discovery_routes.create_workspace_scan",
                   side_effect=HTTPException(503, "Workspace scan persistence is not installed")):
            result = self.client.post(self.prefix + "/scans", json={"entry_ids": [1], "ports": [443]})
            self.assertEqual(result.status_code, 503)
        with patch("ipam_workspace_discovery_routes.collect_workspace_scan_target",
                   side_effect=HTTPException(409, "Workspace scan target changed")):
            result = self.client.post(self.prefix + "/scans/1/targets/2/collect", json={})
            self.assertEqual(result.status_code, 409)
        with patch("ipam_workspace_discovery_routes.collect_workspace_scan_target",
                   side_effect=RuntimeError("internal detail")):
            result = self.client.post(self.prefix + "/scans/1/targets/2/collect", json={})
            self.assertEqual(result.status_code, 500)
            self.assertNotIn("internal detail", result.text)
        with patch("ipam_workspace_discovery_routes.collect_workspace_passive", new_callable=AsyncMock,
                   side_effect=asyncio.TimeoutError):
            result = self.client.post(self.prefix + "/discovery/runs",
                                      json={"source_id": 1, "scope_entry_ids": [1]})
            self.assertEqual(result.status_code, 504)
        with patch("ipam_workspace_discovery_routes.get_workspace_scan",
                   side_effect=HTTPException(403, "Mission membership required")):
            self.assertEqual(self.client.get(self.prefix + "/scans/1").status_code, 403)
        with patch("ipam_workspace_discovery_routes.create_workspace_scan", return_value=None):
            self.assertEqual(self.client.post(self.prefix + "/scans",
                json={"entry_ids": [1], "ports": [443]}).status_code, 500)
        with patch("ipam_workspace_discovery_routes.collect_workspace_scan_target", return_value=None):
            self.assertEqual(self.client.post(self.prefix + "/scans/1/targets/2/collect", json={}).status_code, 500)
        with patch("ipam_workspace_discovery_routes.collect_workspace_passive",
                   new_callable=AsyncMock, return_value=None):
            self.assertEqual(self.client.post(self.prefix + "/discovery/runs",
                json={"source_id": 1, "scope_entry_ids": [1]}).status_code, 500)

    def test_lists_authenticate_bound_pages_and_delegate_current_actor(self):
        page = {"items": [{"id": 40, "origin_mission_id": 5}], "next_before_id": 40}
        for path, symbol in (("/scans", "list_workspace_scans"),
                             ("/discovery/runs", "list_workspace_passive_runs")):
            with self.subTest(path=path), patch("ipam_workspace_discovery_routes." + symbol,
                                                return_value=page) as listing:
                self.assertEqual(self.client.get(self.prefix + path, headers={"authorization": ""}).status_code, 401)
                for query in ("?limit=0", "?limit=101", "?before_id=0",
                              "?before_id=9223372036854775808", "?limit=invalid"):
                    self.assertEqual(self.client.get(self.prefix + path + query).status_code, 422)
                listing.assert_not_called()
                self.assertEqual(self.client.get(self.prefix + path).json(), page)
                listing.assert_called_with(self.db, 5, 7, limit=25, before_id=None)
                self.user.analyst_id = 8
                self.assertEqual(self.client.get(self.prefix + path + "?limit=2&before_id=40").json(), page)
                listing.assert_called_with(self.db, 5, 8, limit=2, before_id=40)
                self.user.analyst_id = 7
                listing.side_effect = HTTPException(404, "Hunt workspace not found")
                self.assertEqual(self.client.get(self.prefix + path).status_code, 404)
                listing.side_effect = HTTPException(503, "Workspace persistence is not installed")
                self.assertEqual(self.client.get(self.prefix + path).status_code, 503)
                listing.side_effect = RuntimeError("internal detail")
                result = self.client.get(self.prefix + path)
                self.assertEqual(result.status_code, 500)
                self.assertNotIn("internal detail", result.text)


if __name__ == "__main__":
    unittest.main()
