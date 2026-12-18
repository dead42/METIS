"""Opt-in correlation tests, using only isolated schemas in the disposable DB."""

import ast
import json
import logging
import os
from pathlib import Path
import sys
import threading
import time
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from typing import Optional

import psycopg2
from psycopg2 import sql
from psycopg2.extras import Json
from fastapi import Cookie, FastAPI, HTTPException, Query
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cross_workspace_iocs import cross_workspace_iocs


@unittest.skipUnless(os.getenv("METIS_DISPOSABLE_CORRELATION_TEST") == "1", "Requires disposable DB opt-in")
class CrossWorkspaceIOCTests(unittest.TestCase):
    def setUp(self):
        expected = {"DATABASE_HOST": "127.0.0.1", "DATABASE_PORT": "1978",
                    "DATABASE_NAME": "resource_scope_disposable", "DATABASE_USER": "postgres"}
        for key, value in expected.items():
            if os.environ.get(key) != value:
                raise RuntimeError(f"{key} must point to the authorized disposable database")
        password = os.environ.get("DATABASE_PASSWORD")
        if not password:
            raise RuntimeError("DATABASE_PASSWORD must be explicit")
        self.config = dict(host=expected["DATABASE_HOST"], port=int(expected["DATABASE_PORT"]),
                           dbname=expected["DATABASE_NAME"], user=expected["DATABASE_USER"],
                           password=password, connect_timeout=5)
        self.schema = "cross_ioc_test_" + uuid.uuid4().hex
        self.root = psycopg2.connect(**self.config)
        self.root.autocommit = True
        self.addCleanup(self.cleanup_schema)
        with self.root.cursor() as cur:
            cur.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(self.schema)))
            cur.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(self.schema)))
            cur.execute("""
                CREATE TABLE missions (id integer PRIMARY KEY, name text, visibility text,
                                       owner_id integer, archived_at timestamptz);
                INSERT INTO missions VALUES (1,'Local','shared',10,NULL),
                    (2,'Other workspace','shared',20,NULL),
                    (3,'Private local','restricted',10,NULL),
                    (4,'Secret workspace','restricted',20,NULL),
                    (5,'Shared without hunt','shared',20,NULL),
                    (6,'Empty workspace','shared',20,NULL);
                CREATE TABLE mission_members (mission_id integer, analyst_id integer);
                INSERT INTO mission_members VALUES (3,11);
                CREATE TABLE hunt_operations (id integer PRIMARY KEY, title text, created_by integer);
                INSERT INTO hunt_operations VALUES (200,'Other hunt',20), (400,'Secret hunt',20);
                CREATE TABLE hunt_team_members (hunt_id integer, analyst_id integer);
                CREATE TABLE mission_hunts (mission_id integer, hunt_id integer, is_workspace boolean);
                INSERT INTO mission_hunts VALUES (2,200,true), (4,400,true);
                CREATE TABLE investigations (id integer PRIMARY KEY, title text, iocs jsonb,
                                             origin_mission_id integer, status text DEFAULT 'Open');
                CREATE TABLE mission_investigations (mission_id integer, investigation_id integer);
                INSERT INTO mission_investigations VALUES (1,12), (1,13), (3,11), (4,23);
            """)
            rows = [
                (11, "Local native", {"domain": ["Exact.Example", "same.com", "same.com"],
                                       "url": ["HTTPS://Case/A"], "sha256": ["abc"],
                                       "ip": ["192.0.2.1"], "": ["invalid"]}, 1),
                (12, "Local linked", {"ip": ["192.0.2.1"]}, None),
                (13, "Local linked from elsewhere", {"ip": ["192.0.2.1"]}, 2),
                (21, "Other native", {"domain": ["Exact.Example", "same.com"],
                                      "url": ["https://case/a"], "other": ["abc"],
                                      "ip": ["192.0.2.1"]}, 2),
                (22, "Legacy outside", json.dumps({"ip": ["192.0.2.1"],
                                                   "domain": ["exact.example"]}), None),
                (23, "Restricted-link outside", {"ip": ["192.0.2.1"]}, None),
                # Synthetic inconsistent legacy data: never expose restricted origin metadata.
                (24, "Restricted-origin outside", {"domain": ["same.com"]}, 4),
                (25, "Malformed legacy", "not-json", None),
                (26, "Wrong JSON shape", {"ip": [1, "", None, {"x": "y"}],
                                          "": ["invalid"]}, None),
                (27, "Shared origin without hunt", {"ip": ["192.0.2.1"]}, 5),
            ]
            for entry_id, title, iocs, origin in rows:
                cur.execute("""INSERT INTO investigations (id, title, iocs, origin_mission_id)
                               VALUES (%s,%s,%s,%s)""",
                            (entry_id, title, Json(iocs), origin))
        self.db = SimpleNamespace(
            get_connection=lambda: psycopg2.connect(**self.config, options=f"-c search_path={self.schema}"),
            return_connection=lambda conn: conn.close())

    def cleanup_schema(self):
        try:
            with self.root.cursor() as cur:
                cur.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(self.schema)))
        finally:
            self.root.close()

    def test_exact_matches_scope_legacy_iocs_and_safe_provenance(self):
        result = cross_workspace_iocs(self.db, 1, 99, 200, 0)
        matches = result["matches"]
        keys = {(m["investigation"]["id"], m["source"]["id"], m["ioc_type"], m["ioc_value"])
                for m in matches}
        self.assertIn((11, 21, "domain", "Exact.Example"), keys)
        self.assertIn((12, 22, "ip", "192.0.2.1"), keys)
        self.assertIn((13, 23, "ip", "192.0.2.1"), keys)
        self.assertNotIn((11, 22, "domain", "Exact.Example"), keys)
        self.assertFalse(any(m["ioc_type"] == "url" or m["ioc_type"] == "sha256" for m in matches))
        self.assertFalse(any(m["source"]["id"] in (11, 12, 13, 25, 26) for m in matches))
        self.assertEqual(len(keys), len(matches))
        shared = next(m["source"] for m in matches if m["source"]["id"] == 21)
        self.assertEqual(shared["origin_mission"], {"id": 2, "name": "Other workspace"})
        self.assertEqual(shared["origin_hunt"], {"id": 200, "title": "Other hunt"})
        no_hunt = next(m["source"] for m in matches if m["source"]["id"] == 27)
        self.assertEqual(no_hunt["origin_mission"], {"id": 5, "name": "Shared without hunt"})
        self.assertIsNone(no_hunt["origin_hunt"])
        for source in (m["source"] for m in matches if m["source"]["id"] in (22, 23, 24)):
            self.assertIsNone(source["origin_mission"])
            self.assertIsNone(source["origin_hunt"])
        self.assertNotIn("Secret", json.dumps(result))
        with self.root.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM mission_investigations")
            self.assertEqual(cur.fetchone()[0], 4)

    def test_merged_excluded_on_both_sides_including_linked_and_null_status_kept(self):
        rows = [
            (41, "Merged local", "merged-local", 1, "Merged"),
            (42, "Outside for merged local", "merged-local", 2, "Open"),
            (43, "Local for merged outside", "merged-source", 1, "Open"),
            (44, "Merged outside", "merged-source", 2, "Merged"),
            (45, "Legacy local", "local-null", 1, None),
            (46, "Closed outside", "local-null", 2, "Closed"),
            (47, "Closed local", "outside-null", 1, "Closed"),
            (48, "Legacy outside", "outside-null", None, None),
            (49, "Merged linked local", "merged-local", None, "Merged"),
        ]
        with self.root.cursor() as cur:
            for entry_id, title, value, origin, status in rows:
                cur.execute("INSERT INTO investigations VALUES (%s,%s,%s,%s,%s)",
                            (entry_id, title, Json({"domain": [value]}), origin, status))
            cur.execute("INSERT INTO mission_investigations VALUES (1,49)")
        result = cross_workspace_iocs(self.db, 1, 99, 200)
        pairs = {(match["investigation"]["id"], match["source"]["id"])
                 for match in result["matches"]}
        self.assertIn((45, 46), pairs)
        self.assertIn((47, 48), pairs)
        self.assertFalse(any(local in (41, 49) or source == 44 for local, source in pairs))
        self.assertNotIn((41, 42), pairs)
        self.assertNotIn((49, 42), pairs)
        self.assertNotIn((43, 44), pairs)

    def test_restricted_authorization_and_stable_pages(self):
        with self.assertRaises(HTTPException) as denied:
            cross_workspace_iocs(self.db, 3, 99)
        self.assertEqual(denied.exception.status_code, 404)
        empty = cross_workspace_iocs(self.db, 6, 99)
        self.assertEqual(empty["matches"], [])
        self.assertFalse(empty["has_more"])
        with self.assertRaises(HTTPException) as missing:
            cross_workspace_iocs(self.db, 999, 99)
        self.assertEqual(missing.exception.status_code, 404)
        restricted = cross_workspace_iocs(self.db, 3, 11)
        self.assertTrue(restricted["matches"])
        self.assertTrue(all(m["investigation"]["id"] == 11 for m in restricted["matches"]))
        all_matches = cross_workspace_iocs(self.db, 1, 10, 200)["matches"]
        pages = []
        for offset in range(len(all_matches)):
            page = cross_workspace_iocs(self.db, 1, 10, 1, offset)
            pages.extend(page["matches"])
            self.assertEqual(page["has_more"], offset + 1 < len(all_matches))
        self.assertEqual(pages, all_matches)

    def test_member_revocation_waits_before_restricted_read(self):
        revocation = self.db.get_connection()
        with revocation.cursor() as cur:
            cur.execute("SELECT id FROM missions WHERE id=3 FOR UPDATE")
            cur.execute("DELETE FROM mission_members WHERE mission_id=3 AND analyst_id=11")
        started = threading.Event()
        def read():
            started.set()
            return cross_workspace_iocs(self.db, 3, 11)
        with ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(read)
            try:
                self.assertTrue(started.wait(5))
                time.sleep(0.2)
                self.assertFalse(future.done())
            finally:
                revocation.commit()
                revocation.close()
            with self.assertRaises(HTTPException) as denied:
                future.result(timeout=5)
            self.assertEqual(denied.exception.status_code, 404)

    def test_route_requires_auth_and_propagates_database_failure(self):
        source = (Path(__file__).resolve().parents[1] / "main.py").read_text(encoding="utf-8")
        node = next(n for n in ast.parse(source).body
                    if isinstance(n, ast.AsyncFunctionDef) and n.name == "get_cross_workspace_iocs")
        node.decorator_list = []
        module = ast.Module(body=[ast.ImportFrom(module="__future__", names=[
            ast.alias(name="annotations")], level=0), node], type_ignores=[])
        ast.fix_missing_locations(module)
        env = {"db": self.db, "get_current_user": lambda token: SimpleNamespace(analyst_id=99) if token else None,
               "Cookie": Cookie, "Query": Query, "HTTPException": HTTPException, "Optional": Optional,
               "logger": logging.getLogger("cross-ioc-test")}
        exec(compile(module, "cross-ioc-test", "exec"), env)
        app = FastAPI()
        app.add_api_route("/correlations", env["get_cross_workspace_iocs"], methods=["GET"])
        with TestClient(app) as client:
            self.assertEqual(client.get("/correlations?mission_id=1").status_code, 401)
            headers = {"Cookie": "session_token=synthetic"}
            self.assertEqual(client.get("/correlations?mission_id=0", headers=headers).status_code, 422)
            self.assertEqual(client.get("/correlations?mission_id=3", headers=headers).status_code, 404)
            self.assertEqual(client.get("/correlations?mission_id=1&limit=1", headers=headers).status_code, 200)
            with self.root.cursor() as cur:
                cur.execute("DROP TABLE investigations")
            self.assertEqual(client.get("/correlations?mission_id=1", headers=headers).status_code, 500)


if __name__ == "__main__":
    unittest.main()
