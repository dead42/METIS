"""Disposable PostgreSQL interface routing and transactional audit regressions."""

import ast
import logging
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Optional

import psycopg2
from fastapi import Cookie, FastAPI, HTTPException, Request
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from database import DatabaseHandler
from ipam_workspace_interface_routes import build_ipam_workspace_interface_router
from models import DeviceInterfaceUpdate
from backend.tests import test_ipam_workspace_discovery_listing as fixtures


class WorkspaceInterfaceTests(fixtures.WorkspaceDiscoveryListingTests):
    def setUp(self):
        super().setUp()
        with self.conn.cursor() as cur:
            cur.execute("""
                CREATE TABLE ipam_device_interfaces (
                    id SERIAL PRIMARY KEY, parent_entry_id INTEGER REFERENCES ipam_entries(id),
                    interface_name TEXT NOT NULL, sub_interface TEXT, ip_address TEXT, subnet_mask TEXT,
                    vlan INTEGER, description TEXT, admin_status TEXT, created_at TIMESTAMPTZ DEFAULT now()
                );
                CREATE TABLE ipam_device_interfaces_enriched (
                    id SERIAL PRIMARY KEY, ipam_entry_id INTEGER REFERENCES ipam_entries(id),
                    interface_name TEXT NOT NULL, ifindex INTEGER, ip_address TEXT, subnet_mask TEXT,
                    vlan INTEGER, native_vlan INTEGER, description TEXT, admin_status TEXT,
                    oper_status TEXT, mac_address TEXT, last_seen TIMESTAMPTZ DEFAULT now(),
                    UNIQUE(ipam_entry_id, interface_name)
                );
                CREATE UNIQUE INDEX idx_ipam_iface_unique ON ipam_device_interfaces
                    (parent_entry_id, interface_name, COALESCE(sub_interface, ''));
                CREATE TABLE audit_log (
                    id SERIAL PRIMARY KEY, action TEXT, category TEXT, actor_id INTEGER,
                    actor_name TEXT, actor_email TEXT, details JSONB
                );
                INSERT INTO ipam_entries (id, network, network_location, origin_mission_id)
                    VALUES (3, '203.0.113.1', 'global', NULL);
                INSERT INTO ipam_device_interfaces (parent_entry_id, interface_name)
                    VALUES (1, 'manual'), (2, 'other'), (3, 'global');
                INSERT INTO ipam_device_interfaces_enriched (ipam_entry_id, interface_name)
                    VALUES (1, 'enriched'), (2, 'other-enriched'), (3, 'global-enriched'),
                           (1, 'manual');
            """)
        self.conn.commit()
        self.user = SimpleNamespace(analyst_id=10, analyst_name="Actor", email="actor@example.invalid")

        def require_auth(request: Request):
            if request.headers.get("authorization") != "test":
                raise HTTPException(401, "Not authenticated")
            return self.user

        app = FastAPI()
        app.include_router(build_ipam_workspace_interface_router(self, require_auth))
        self.client = TestClient(app, headers={"authorization": "test"})
        self.addCleanup(self.client.close)
        self.url = "/api/ipam/workspaces/1"

    def global_interface_client(self):
        source = (Path(__file__).resolve().parents[1] / "main.py").read_text(encoding="utf-8")
        endpoint = next(node for node in ast.parse(source).body
                        if isinstance(node, ast.AsyncFunctionDef)
                        and node.name == "update_device_interface_endpoint")
        endpoint.decorator_list = []
        namespace = {
            "Optional": Optional, "Cookie": Cookie, "HTTPException": HTTPException,
            "DeviceInterfaceUpdate": DeviceInterfaceUpdate, "logger": logging.getLogger(__name__),
            "db": SimpleNamespace(update_device_interface=lambda iface_id, **kwargs:
                                  DatabaseHandler.update_device_interface(self, iface_id, **kwargs)),
            "get_current_user": lambda token: self.user if token else None,
        }
        exec(compile(ast.Module(body=[endpoint], type_ignores=[]), "<interface-route>", "exec"), namespace)
        app = FastAPI()
        app.add_api_route("/api/ipam/interfaces/{iface_id}",
                          namespace["update_device_interface_endpoint"], methods=["PUT"])
        client = TestClient(app, cookies={"session_token": "test"})
        self.addCleanup(client.close)
        return client

    def test_vlan_null_clears_and_omission_preserves_manual_and_enriched_interfaces(self):
        global_client = self.global_interface_client()
        cases = ((global_client, "/api/ipam/interfaces/3", "ipam_device_interfaces", 3, False, False),
                 (global_client, "/api/ipam/interfaces/-3", "ipam_device_interfaces_enriched", 3, True, False),
                 (global_client, "/api/ipam/interfaces/1", "ipam_device_interfaces", 1, False, True),
                 (global_client, "/api/ipam/interfaces/-1", "ipam_device_interfaces_enriched", 1, True, True),
                 (self.client, self.url + "/interfaces/1", "ipam_device_interfaces", 1, False, True),
                 (self.client, self.url + "/interfaces/-1", "ipam_device_interfaces_enriched", 1, True, True))
        for client, url, table, iface_id, enriched, audited in cases:
            with self.subTest(url=url):
                with self.conn.cursor() as cur:
                    cur.execute(f"UPDATE {table} SET vlan = 42, description = 'original'"
                                + (", native_vlan = 66" if enriched else "") + " WHERE id = %s", (iface_id,))
                    cur.execute("DELETE FROM audit_log")
                self.conn.commit()
                self.assertEqual(client.put(url, json={"description": "changed"}).status_code, 200)
                self.assertEqual(client.put(url, json={}).status_code, 200)
                for invalid in (0, 4095, "not-a-vlan"):
                    self.assertEqual(client.put(url, json={"vlan": invalid}).status_code, 422)
                with self.conn.cursor() as cur:
                    cur.execute(f"SELECT vlan, description{', native_vlan' if enriched else ''} FROM {table} WHERE id = %s",
                                (iface_id,))
                    self.assertEqual(cur.fetchone(), (42, "changed", 66) if enriched else (42, "changed"))
                    cur.execute("SELECT COUNT(*) FROM audit_log")
                    self.assertEqual(cur.fetchone()[0], int(audited))
                self.conn.rollback()
                self.assertEqual(client.put(url, json={"vlan": None, "description": None}).status_code, 200)
                with self.conn.cursor() as cur:
                    cur.execute(f"SELECT vlan, description{', native_vlan' if enriched else ''} FROM {table} WHERE id = %s",
                                (iface_id,))
                    self.assertEqual(cur.fetchone(), (None, "changed", None) if enriched else (None, "changed"))
                    cur.execute("SELECT action, details->>'mission_id' FROM audit_log ORDER BY id")
                    self.assertEqual(cur.fetchall(), [("ipam_interface_updated", "1")] * (2 if audited else 0))
                self.conn.rollback()
                if enriched and audited and client is self.client:
                    interface = next(item for item in client.get(self.url + "/1/interfaces").json() if item["id"] == -1)
                    self.assertIsNone(interface["vlan"])
                if enriched:
                    with self.conn.cursor() as cur:
                        cur.execute("UPDATE ipam_device_interfaces_enriched SET native_vlan = 77 WHERE id = %s",
                                    (iface_id,))
                    self.conn.commit()
                    self.assertEqual(client.put(url, json={}).status_code, 200)
                    with self.conn.cursor() as cur:
                        cur.execute("SELECT vlan, native_vlan FROM ipam_device_interfaces_enriched WHERE id = %s",
                                    (iface_id,))
                        self.assertEqual(cur.fetchone(), (None, 77))
                    self.conn.rollback()
                    self.assertEqual(client.put(url, json={"vlan": None}).status_code, 200)
                    with self.conn.cursor() as cur:
                        cur.execute("SELECT vlan, native_vlan FROM ipam_device_interfaces_enriched WHERE id = %s",
                                    (iface_id,))
                        self.assertEqual(cur.fetchone(), (None, None))
                    self.conn.rollback()

    def test_vlan_clear_enforces_origin_and_rolls_back_on_audit_failure(self):
        global_client = self.global_interface_client()
        for client, url in ((global_client, "/api/ipam/interfaces/-1"),
                            (self.client, self.url + "/interfaces/-1")):
            with self.subTest(url=url):
                with self.conn.cursor() as cur:
                    cur.execute("UPDATE ipam_device_interfaces_enriched SET vlan = 42, native_vlan = 66 WHERE id = 1")
                self.conn.commit()
                self.user.analyst_id = 20
                self.assertEqual(client.put(url, json={"vlan": None}).status_code, 403)
                self.user.analyst_id = 10
                with self.conn.cursor() as cur:
                    cur.execute("ALTER TABLE audit_log ADD CONSTRAINT reject_vlan_audit CHECK (false) NOT VALID")
                self.conn.commit()
                self.assertEqual(client.put(url, json={"vlan": None}).status_code, 500)
                with self.conn.cursor() as cur:
                    cur.execute("SELECT vlan, native_vlan FROM ipam_device_interfaces_enriched WHERE id = 1")
                    self.assertEqual(cur.fetchone(), (42, 66))
                    cur.execute("SELECT COUNT(*) FROM audit_log")
                    self.assertEqual(cur.fetchone()[0], 0)
                    cur.execute("ALTER TABLE audit_log DROP CONSTRAINT reject_vlan_audit")
                self.conn.commit()

    def test_scoped_lists_and_global_reads_include_their_correct_origins(self):
        self.assertEqual(self.client.get(self.url + "/all-interfaces", headers={"authorization": ""}).status_code, 401)
        result = self.client.get(self.url + "/all-interfaces").json()
        self.assertEqual({row["id"] for row in result}, {1, -1})
        self.assertEqual({row["origin_mission_id"] for row in result}, {1})
        self.assertEqual({row["id"] for row in self.client.get(self.url + "/1/interfaces").json()}, {1, -1})
        self.assertEqual(self.client.get(self.url + "/2/interfaces").json(), [])
        self.assertEqual({row["id"] for row in self.client.get(self.url + "/1/interfaces-enriched").json()}, {1, 4})
        self.assertEqual(self.client.get(self.url + "/2/interfaces-enriched").json(), [])
        global_rows = DatabaseHandler.get_all_device_interfaces(self)
        self.assertEqual({row["origin_mission_id"] for row in global_rows}, {None, 1, 2})

    def test_create_update_delete_and_origin_authorization(self):
        result = self.client.post(self.url + "/1/interfaces", json={"interface_name": "new"})
        self.assertEqual(result.status_code, 200)
        created = result.json()["id"]
        self.assertEqual(self.client.put(self.url + f"/interfaces/{created}", json={"description": "edited"}).status_code, 200)
        self.assertEqual(self.client.put(self.url + "/interfaces/-1", json={"description": "enriched edited"}).status_code, 200)
        self.assertEqual(self.client.delete(self.url + f"/interfaces/{created}").status_code, 200)
        self.assertEqual(self.client.delete(self.url + "/interfaces/-1").status_code, 200)
        for path, verb, body in (("/2/interfaces", "post", {"interface_name": "bad"}),
                                 ("/interfaces/2", "put", {"description": "bad"}),
                                 ("/interfaces/-2", "delete", None),
                                 ("/interfaces/3", "delete", None)):
            self.assertEqual(self.client.request(verb, self.url + path, json=body).status_code, 404)
        self.user.analyst_id = 20
        self.assertEqual(self.client.post(self.url + "/1/interfaces", json={"interface_name": "no"}).status_code, 403)
        with self.conn.cursor() as cur:
            cur.execute("SELECT action, actor_id, details->>'mission_id' FROM audit_log ORDER BY id")
            rows = cur.fetchall()
        self.conn.rollback()
        self.assertEqual([row[0] for row in rows], [
            "ipam_interface_created", "ipam_interface_updated", "ipam_interface_updated",
            "ipam_interface_deleted", "ipam_interface_deleted"])
        self.assertTrue(all(row[1:] == (10, "1") for row in rows))

    def test_enriched_unsupported_field_returns_422_without_audit(self):
        for body in ({"sub_interface": "unsupported"},
                     {"sub_interface": "ignored", "description": "must not save"},
                     {"sub_interface": None, "description": "must not save"}):
            with self.subTest(body=body):
                response = self.client.put(self.url + "/interfaces/-1", json=body)
                self.assertEqual(response.status_code, 422)
                self.assertIn("sub_interface", response.json()["detail"])
        with self.conn.cursor() as cur:
            cur.execute("SELECT description FROM ipam_device_interfaces_enriched WHERE id = 1")
            self.assertIsNone(cur.fetchone()[0])
            cur.execute("SELECT COUNT(*) FROM audit_log")
            self.assertEqual(cur.fetchone()[0], 0)
        self.conn.rollback()
        self.assertEqual(self.client.put(self.url + "/interfaces/-1",
            json={"description": "saved"}).status_code, 200)
        self.assertEqual(self.client.put(self.url + "/interfaces/1",
            json={"sub_interface": "10", "description": "manual"}).status_code, 200)

    def test_audit_failure_rolls_back_create_update_and_delete(self):
        with self.conn.cursor() as cur:
            cur.execute("ALTER TABLE audit_log ADD CONSTRAINT reject_audit CHECK (false) NOT VALID")
        self.conn.commit()
        self.assertEqual(self.client.post(self.url + "/1/interfaces", json={"interface_name": "rollback"}).status_code, 500)
        self.assertEqual(self.client.put(self.url + "/interfaces/1", json={"description": "rollback"}).status_code, 500)
        self.assertEqual(self.client.delete(self.url + "/interfaces/-1").status_code, 500)
        with self.conn.cursor() as cur:
            cur.execute("SELECT interface_name, description FROM ipam_device_interfaces WHERE parent_entry_id = 1")
            self.assertEqual(cur.fetchall(), [("manual", None)])
            cur.execute("SELECT COUNT(*) FROM ipam_device_interfaces_enriched WHERE id = 1")
            self.assertEqual(cur.fetchone()[0], 1)
            cur.execute("SELECT COUNT(*) FROM audit_log")
            self.assertEqual(cur.fetchone()[0], 0)
        self.conn.rollback()

    def test_archive_and_conflicts_do_not_mutate_or_audit(self):
        self.assertEqual(self.client.post(self.url + "/1/interfaces",
                         json={"interface_name": "manual"}).status_code, 409)
        with self.conn.cursor() as cur:
            cur.execute("UPDATE missions SET archived_at = now() WHERE id = 1")
        self.conn.commit()
        self.assertEqual(self.client.get(self.url + "/1/interfaces").status_code, 200)
        for method, path, body in (("post", "/1/interfaces", {"interface_name": "blocked"}),
                                   ("put", "/interfaces/1", {"description": "blocked"}),
                                   ("delete", "/interfaces/-1", None)):
            self.assertEqual(self.client.request(method, self.url + path, json=body).status_code, 409)
        with self.conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM audit_log")
            self.assertEqual(cur.fetchone()[0], 0)
        self.conn.rollback()

    def test_manual_duplicate_create_and_rename_return_409_for_both_paths(self):
        actor = {"id": 10, "name": "Actor", "email": "actor@example.invalid"}
        response = self.client.post(self.url + "/1/interfaces", json={"interface_name": "manual"})
        self.assertEqual(response.status_code, 409)
        created = self.client.post(self.url + "/1/interfaces", json={"interface_name": "second"}).json()["id"]
        response = self.client.put(self.url + f"/interfaces/{created}", json={"interface_name": "manual"})
        self.assertEqual(response.status_code, 409)
        self.assertIn("already exist", response.json()["detail"])
        with self.assertRaises(HTTPException) as create_error:
            DatabaseHandler.create_device_interface(self, 1, "manual", actor=actor)
        self.assertEqual(create_error.exception.status_code, 409)
        with self.assertRaises(HTTPException) as update_error:
            DatabaseHandler.update_device_interface(self, created, actor=actor, interface_name="manual")
        self.assertEqual(update_error.exception.status_code, 409)
        with self.conn.cursor() as cur:
            cur.execute("SELECT interface_name FROM ipam_device_interfaces WHERE id = %s", (created,))
            self.assertEqual(cur.fetchone()[0], "second")
            cur.execute("SELECT action FROM audit_log ORDER BY id")
            self.assertEqual(cur.fetchall(), [("ipam_interface_created",)])
        self.conn.rollback()

    def test_unrelated_audit_unique_violation_is_not_reported_as_duplicate_interface(self):
        with self.conn.cursor() as cur:
            cur.execute("CREATE UNIQUE INDEX audit_unique ON audit_log (action, actor_id)")
            cur.execute("""INSERT INTO audit_log(action, actor_id)
                           VALUES ('ipam_interface_created', 10)""")
        self.conn.commit()
        response = self.client.post(self.url + "/1/interfaces", json={"interface_name": "new"})
        self.assertEqual(response.status_code, 500)
        actor = {"id": 10, "name": "Actor", "email": "actor@example.invalid"}
        with self.assertRaises(psycopg2.errors.UniqueViolation):
            DatabaseHandler.create_device_interface(self, 1, "new", actor=actor)
        with self.conn.cursor() as cur:
            cur.execute("SELECT count(*) FROM ipam_device_interfaces WHERE interface_name = 'new'")
            self.assertEqual(cur.fetchone()[0], 0)
        self.conn.rollback()

    def test_legacy_writes_audit_actual_workspace_origin_even_without_scope(self):
        actor = {"id": 10, "name": "Actor", "email": "actor@example.invalid"}
        new_id = DatabaseHandler.create_device_interface(self, 1, "legacy-api", actor=actor)
        self.assertTrue(DatabaseHandler.update_device_interface(self, -1, actor=actor, description="edited"))
        self.assertTrue(DatabaseHandler.delete_device_interface(self, new_id, actor=actor))
        with self.conn.cursor() as cur:
            cur.execute("SELECT action, details->>'mission_id' FROM audit_log ORDER BY id")
            self.assertEqual(cur.fetchall(), [("ipam_interface_created", "1"),
                                             ("ipam_interface_updated", "1"),
                                             ("ipam_interface_deleted", "1")])
            cur.execute("ALTER TABLE audit_log ADD CONSTRAINT reject_audit CHECK (false) NOT VALID")
        self.conn.commit()
        with self.assertRaises(Exception):
            DatabaseHandler.update_device_interface(self, 1, actor=actor, description="rollback")
        with self.conn.cursor() as cur:
            cur.execute("SELECT description FROM ipam_device_interfaces WHERE id = 1")
            self.assertIsNone(cur.fetchone()[0])
        self.conn.rollback()
