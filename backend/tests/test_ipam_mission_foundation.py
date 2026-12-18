"""Opt-in SQL foundation tests. Uses only a temporary schema in the disposable DB."""
import os
import ast
import asyncio
import json
import logging
import csv
import io
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
import sys
import unittest
import uuid

import psycopg2
from psycopg2 import sql
from psycopg2.extras import RealDictCursor, Json
from fastapi import Cookie, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi import FastAPI
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from missions import require_shared_origin
from database import DatabaseHandler
from db_management import DatabaseManager, _validate_restored_ipam_origins
from ipam_fill_empty import fill_empty_ipam_entries
from ipam_clear_field import clear_ipam_field, StaleIPAMFieldError
from ipam_subnet_delete import AmbiguousSubnetError, delete_subnet_entries_by_identity
from ipam_advanced_service import IPAMAdvancedService
from ipam_discovery_service import _build_ipam_only_topology
from ipam_workspace_topology import build_workspace_inventory_topology
from ipam_workspace_scan import create_workspace_scan, collect_workspace_scan_target, get_workspace_scan
from ipam_workspace_passive import collect_workspace_passive, get_workspace_passive_run
from ipam_discovery_service import DiscoveryResults
from ipam_topology_layers import build_layered_topology
from ipam_scan_snapshot import scan_inventory_snapshot
from database import ScanReviewStateError
from ipam_dhcp_review import build_dhcp_review_router
from models import IPAMEntryUpdate, IPAMBulkDeleteRequest, IPAMSubnetDeleteRequest
import models
from types import SimpleNamespace
from unittest.mock import patch
import database as database_module


@unittest.skipUnless(os.getenv("METIS_DISPOSABLE_IPAM_TEST") == "1", "Requires disposable DB opt-in")
class IpamMissionFoundationTests(unittest.TestCase):
    def setUp(self):
        expected = {
            "DATABASE_HOST": "127.0.0.1",
            "DATABASE_PORT": "1978",
            "DATABASE_NAME": "resource_scope_disposable",
            "DATABASE_USER": "postgres",
        }
        for key, value in expected.items():
            if os.environ.get(key) != value:
                raise RuntimeError(f"{key} must point to the authorized disposable database")
        password = os.environ.get("DATABASE_PASSWORD")
        if not password:
            raise RuntimeError("DATABASE_PASSWORD must be explicit")
        self.config = dict(host=expected["DATABASE_HOST"], port=int(expected["DATABASE_PORT"]),
                           dbname=expected["DATABASE_NAME"], user=expected["DATABASE_USER"],
                           password=password, connect_timeout=5)
        self.schema = "ipam_scope_test_" + uuid.uuid4().hex
        self.root = psycopg2.connect(**self.config)
        self.root.autocommit = True
        self.addCleanup(self.cleanup_schema)
        self.migration = (Path(__file__).resolve().parents[1] /
                          "migrations/0032_ipam_mission_origins.sql").read_text(encoding="utf-8")
        with self.root.cursor() as cur:
            cur.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(self.schema)))
            cur.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(self.schema)))
            cur.execute("""
                CREATE TABLE missions (
                    id INTEGER PRIMARY KEY, owner_id INTEGER NOT NULL,
                    visibility TEXT NOT NULL, archived_at TIMESTAMPTZ
                );
                INSERT INTO missions VALUES (1, 10, 'shared', NULL), (2, 20, 'shared', NULL),
                    (3, 10, 'restricted', NULL), (4, 10, 'shared', now());
                CREATE TABLE mission_members (mission_id INTEGER, analyst_id INTEGER);
                INSERT INTO mission_members VALUES (1, 11), (3, 11);
                CREATE TABLE hunt_operations (id INTEGER PRIMARY KEY, created_by INTEGER);
                CREATE TABLE hunt_team_members (hunt_id INTEGER, analyst_id INTEGER);
                CREATE TABLE mission_hunts (mission_id INTEGER, hunt_id INTEGER, is_workspace BOOLEAN);
                CREATE TABLE ipam_entries (
                    id SERIAL PRIMARY KEY, network TEXT NOT NULL, network_location TEXT NOT NULL,
                    system_name TEXT,
                    UNIQUE(network, network_location)
                );
                -- Older installations can have both bootstrap constraints.
                ALTER TABLE ipam_entries ADD CONSTRAINT ipam_entries_network_location_key
                    UNIQUE(network, network_location);
                INSERT INTO ipam_entries (network, network_location, system_name)
                    VALUES ('192.0.2.10', 'Synthetic site', 'legacy');
            """)

    def cleanup_schema(self):
        try:
            with self.root.cursor() as cur:
                cur.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(self.schema)))
        finally:
            self.root.close()

    def connect(self):
        conn = psycopg2.connect(**self.config, options=f"-c search_path={self.schema}")
        self.addCleanup(conn.close)
        return conn

    def migrate(self):
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(self.migration)

    def prepare_inventory(self):
        with self.root.cursor() as cur:
            cur.execute("""ALTER TABLE ipam_entries
                ADD vlan integer, ADD interface text, ADD device_type text, ADD os text,
                ADD description text, ADD has_elastic boolean, ADD has_hx boolean,
                ADD has_sysmon boolean, ADD has_vuln_scan boolean, ADD has_ktc boolean,
                ADD comments jsonb, ADD criticality text, ADD security_zone text,
                ADD mac_address text, ADD gateway text, ADD dhcp_enabled boolean,
                ADD dhcp_range_start text, ADD dhcp_range_end text, ADD dns_primary text,
                ADD dns_secondary text, ADD os_hash text, ADD baseline_os_hash text,
                ADD entry_origin text, ADD origin_metadata jsonb, ADD owner_analyst_id integer,
                ADD first_observed_at timestamptz, ADD last_observed_at timestamptz,
                ADD last_active_scan_at timestamptz, ADD discovered_open_ports jsonb,
                ADD scan_confidence_summary jsonb, ADD do_not_scan boolean,
                ADD updated_by text,
                ADD created_at timestamptz DEFAULT now(), ADD updated_at timestamptz DEFAULT now();
                CREATE TABLE analyst_profiles (id integer PRIMARY KEY, email text, registration_status text);
                CREATE TABLE audit_log (id serial PRIMARY KEY, action text, category text, actor_id integer,
                    actor_name text, actor_email text, target_type text, target_id integer, details jsonb);""")
        db = DatabaseHandler.__new__(DatabaseHandler)
        db.get_connection = self.connect
        db.return_connection = lambda conn: conn.close()
        return db

    def test_workspace_topology_is_authorized_inventory_only(self):
        db = self.prepare_inventory()
        with self.assertRaises(HTTPException) as pending:
            db.get_all_ipam_entries_basic(mission_id=1, analyst_id=10)
        self.assertEqual(pending.exception.status_code, 503)
        self.migrate()
        with self.root.cursor() as cur:
            cur.execute("""INSERT INTO ipam_entries
                (network,network_location,system_name,origin_mission_id)
                VALUES ('192.0.2.10','Synthetic site','workspace one',1),
                       ('192.0.2.10','Synthetic site','workspace two',2),
                       ('192.0.2.11','Synthetic site','workspace peer',1)""")
        source = (Path(__file__).resolve().parents[1] / 'main.py').read_text(encoding='utf-8')
        node = next(n for n in ast.parse(source).body
                    if isinstance(n, ast.AsyncFunctionDef) and n.name == 'get_ipam_workspace_topology')
        node.decorator_list = []
        module = ast.Module(body=[ast.ImportFrom(module='__future__', names=[
            ast.alias(name='annotations')], level=0), node], type_ignores=[])
        ast.fix_missing_locations(module)
        from ipam_topology_observation import attach_inventory_observations
        env = dict(db=db, Cookie=Cookie, HTTPException=HTTPException,
                   get_current_user=lambda token: SimpleNamespace(analyst_id=int(token)) if token else None,
                   _build_ipam_only_topology=_build_ipam_only_topology,
                   attach_inventory_observations=attach_inventory_observations,
                   logger=logging.getLogger('workspace-topology-test'))
        exec(compile(module, 'workspace-topology-test', 'exec'), env)
        async def exercise():
            result = await env['get_ipam_workspace_topology'](1, session_token='10')
            self.assertEqual(result['scope'], 'workspace_inventory_only')
            self.assertEqual(result['mission_id'], 1)
            self.assertEqual(result['links'], [])
            labels = {n['label'] for n in result['nodes']}
            self.assertEqual(labels, {'workspace one', 'workspace peer'})
            self.assertNotIn('legacy', json.dumps(result))
            self.assertNotIn('workspace two', json.dumps(result))
            with self.assertRaises(HTTPException) as hidden:
                await env['get_ipam_workspace_topology'](3, session_token='99')
            self.assertEqual(hidden.exception.status_code, 404)
            with self.assertRaises(HTTPException) as anonymous:
                await env['get_ipam_workspace_topology'](1, session_token=None)
            self.assertEqual(anonymous.exception.status_code, 401)
            other = await env['get_ipam_workspace_topology'](2, session_token='20')
            self.assertEqual([n['label'] for n in other['nodes']], ['workspace two'])
        asyncio.run(exercise())

    def test_workspace_inventory_interface_projection_has_explicit_scope(self):
        db = self.prepare_inventory()
        with self.root.cursor() as cur:
            cur.execute("""CREATE TABLE ipam_device_interfaces (
                id serial PRIMARY KEY, parent_entry_id integer REFERENCES ipam_entries(id),
                interface_name text, sub_interface text, ip_address text, subnet_mask text,
                vlan integer, description text, admin_status text);
                CREATE TABLE ipam_device_interfaces_enriched (
                id serial PRIMARY KEY, ipam_entry_id integer, interface_name text);
                CREATE TABLE ipam_physical_links (
                id serial PRIMARY KEY, src_ipam_entry_id integer, dst_ipam_entry_id integer,
                evidence_type text);
                INSERT INTO hunt_operations(id,created_by) VALUES (101,10),(102,20);
                INSERT INTO mission_hunts(mission_id,hunt_id,is_workspace)
                    VALUES (1,101,true),(2,102,true)""")
        with self.assertRaises(HTTPException) as pending:
            build_workspace_inventory_topology(db, 1, 10)
        self.assertEqual(pending.exception.status_code, 503)
        self.migrate()
        with self.root.cursor() as cur:
            cur.execute("""INSERT INTO ipam_entries(network,network_location,system_name,origin_mission_id)
                VALUES ('192.0.2.10','Synthetic site','workspace one',1),
                       ('192.0.2.10','Other site','same IP',1),
                       ('192.0.2.10','Synthetic site','workspace two',2)
                RETURNING id""")
            one, duplicate_ip, two = [row[0] for row in cur.fetchall()]
            cur.execute("""INSERT INTO ipam_device_interfaces(parent_entry_id,interface_name)
                VALUES (1,'global'), (%s,'one-a'), (%s,'one-b'),
                       (%s,'one-c'), (%s,'two')""", (one, one, duplicate_ip, two))
            cur.execute("""INSERT INTO ipam_device_interfaces_enriched(ipam_entry_id,interface_name)
                VALUES (%s,'unverified collection')""", (one,))
            cur.execute("""INSERT INTO ipam_physical_links(src_ipam_entry_id,dst_ipam_entry_id,evidence_type)
                VALUES (%s,%s,'lldp'),(%s,%s,'manual')""", (one, two, one, duplicate_ip))

        result = build_workspace_inventory_topology(db, 1, 99)
        self.assertEqual(result["scope"], "workspace_inventory_interfaces_only")
        self.assertEqual(result["links"], [])
        self.assertEqual([node["id"] for node in result["nodes"]],
                         [f"entry:{one}", f"entry:{duplicate_ip}"])
        self.assertEqual([node["network"] for node in result["nodes"]],
                         ['192.0.2.10', '192.0.2.10'])
        self.assertEqual([i["interface_name"] for n in result["nodes"] for i in n["interfaces"]],
                         ['one-a', 'one-b', 'one-c'])
        self.assertTrue(all(i["provenance"] == "inventory_interface_attachment"
                            and i["origin_mission_id"] == 1
                            for n in result["nodes"] for i in n["interfaces"]))
        self.assertNotIn('unverified collection', json.dumps(result))
        self.assertNotIn('workspace two', json.dumps(result))
        self.assertNotIn('global', json.dumps(result))
        self.assertFalse(result["nodes_truncated"])
        self.assertFalse(result["interfaces_truncated"])

        limited = build_workspace_inventory_topology(db, 1, 10, max_nodes=1, max_interfaces=1)
        self.assertTrue(limited["nodes_truncated"])
        self.assertTrue(limited["interfaces_truncated"])
        self.assertEqual([node["ipam_entry_id"] for node in limited["nodes"]], [one])
        self.assertEqual(len(limited["nodes"][0]["interfaces"]), 1)
        other = build_workspace_inventory_topology(db, 2, 20)
        self.assertEqual([node["ipam_entry_id"] for node in other["nodes"]], [two])
        with self.assertRaises(HTTPException) as hidden:
            build_workspace_inventory_topology(db, 3, 99)
        self.assertEqual(hidden.exception.status_code, 404)
        with self.assertRaises(HTTPException) as not_workspace:
            build_workspace_inventory_topology(db, 3, 10)
        self.assertEqual(not_workspace.exception.status_code, 404)
        for kwargs in ({"max_nodes": 0}, {"max_nodes": 2001}, {"max_interfaces": 10001}):
            with self.assertRaises(ValueError):
                build_workspace_inventory_topology(db, 1, 10, **kwargs)
        with self.root.cursor() as cur:
            cur.execute("DROP TABLE ipam_device_interfaces")
        with self.assertRaises(psycopg2.Error):
            build_workspace_inventory_topology(db, 1, 10)

    def test_workspace_scan_persists_only_explicit_native_evidence(self):
        db = self.prepare_inventory()
        self.migrate()
        actor = {'id': 10, 'name': 'Actor', 'email': 'actor@example.invalid'}
        other_actor = {'id': 20, 'name': 'Other', 'email': 'other@example.invalid'}
        with self.root.cursor() as cur:
            cur.execute("""INSERT INTO hunt_operations(id,created_by) VALUES (101,10),(102,20);
                INSERT INTO mission_hunts(mission_id,hunt_id,is_workspace) VALUES (1,101,true),(2,102,true);
                INSERT INTO ipam_entries(network,network_location,origin_mission_id,do_not_scan)
                VALUES ('192.0.2.10','Synthetic site',1,false),
                       ('192.0.2.10','Other site',1,false),
                       ('192.0.2.10','Synthetic site',2,false),
                       ('192.0.2.11','Synthetic site',1,false),
                       ('192.0.2.12','Synthetic site',1,true) RETURNING id""")
            one, duplicate, other, second, excluded = [row[0] for row in cur.fetchall()]
        with self.assertRaises(HTTPException) as pending:
            create_workspace_scan(db, 1, actor, [one], [443])
        self.assertEqual(pending.exception.status_code, 503)
        pending_sql = (Path(__file__).resolve().parents[1] /
                       'migrations/0034_ipam_workspace_scans.sql').read_text(encoding='utf-8')
        with self.root.cursor() as cur:
            cur.execute(pending_sql)
            cur.execute("ALTER TABLE ipam_workspace_scan_targets DISABLE TRIGGER ipam_workspace_scan_target_scope")
        with self.assertRaises(HTTPException) as incomplete:
            create_workspace_scan(db, 1, actor, [one], [443])
        self.assertEqual(incomplete.exception.status_code, 503)
        with self.root.cursor() as cur:
            cur.execute("ALTER TABLE ipam_workspace_scan_targets ENABLE TRIGGER ipam_workspace_scan_target_scope")
        for selected in ([1], [one, other], [one, duplicate], [excluded], [one, one]):
            with self.assertRaises(ValueError):
                create_workspace_scan(db, 1, actor, selected, [443])
        with self.assertRaises(HTTPException):
            create_workspace_scan(db, 1, {'id': 99}, [one], [443])
        for ports in ([], [0], [443, 443], [True]):
            with self.assertRaises(ValueError):
                create_workspace_scan(db, 1, actor, [one], ports)

        with self.root.cursor() as cur:
            cur.execute("""ALTER TABLE audit_log ADD CONSTRAINT reject_workspace_created
                           CHECK (action <> 'workspace_ipam_scan_created') NOT VALID""")
        with self.assertRaises(psycopg2.Error):
            create_workspace_scan(db, 1, actor, [one], [443])
        with self.root.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM ipam_workspace_scan_jobs")
            self.assertEqual(cur.fetchone()[0], 0)
            cur.execute("ALTER TABLE audit_log DROP CONSTRAINT reject_workspace_created")
        job = create_workspace_scan(db, 1, actor, [one, second], [443, 22])
        other_job = create_workspace_scan(db, 2, other_actor, [other], [443])
        self.assertIsNone(get_workspace_scan(db, 2, job, 20))
        workspace_job = get_workspace_scan(db, 1, job, 10)
        self.assertEqual(workspace_job['origin_mission_id'], 1)
        target = workspace_job['targets'][0]
        self.assertEqual(target['ipam_entry_id'], one)
        self.assertEqual(target['ports'], [22, 443])
        with self.root.cursor() as cur:
            with self.assertRaises(psycopg2.Error):
                cur.execute("""INSERT INTO ipam_workspace_scan_targets
                    (job_id,origin_mission_id,ipam_entry_id,ip_address,ports)
                    VALUES (%s,1,%s,'192.0.2.10','[443]')""", (job, other))

        calls = []
        def fake_probe(ip, ports, timeout):
            calls.append((ip, ports, timeout))
            return {22: 'closed', 443: 'open'}
        with self.assertRaises(HTTPException):
            collect_workspace_scan_target(db, 2, job, target['id'], other_actor, collector=fake_probe)
        self.assertEqual(calls, [])
        with self.root.cursor() as cur:
            cur.execute("UPDATE ipam_entries SET do_not_scan=true WHERE id=%s", (one,))
        with self.assertRaises(HTTPException):
            collect_workspace_scan_target(db, 1, job, target['id'], actor, collector=fake_probe)
        self.assertEqual(calls, [])
        with self.root.cursor() as cur:
            cur.execute("UPDATE ipam_entries SET do_not_scan=false WHERE id=%s", (one,))
            cur.execute("""ALTER TABLE audit_log ADD CONSTRAINT reject_workspace_collected
                           CHECK (action <> 'workspace_ipam_scan_collected') NOT VALID""")
        with self.assertRaises(psycopg2.Error):
            collect_workspace_scan_target(db, 1, job, target['id'], actor, collector=fake_probe)
        self.assertEqual(get_workspace_scan(db, 1, job, 10)['targets'][0]['status'], 'pending')
        with self.root.cursor() as cur:
            cur.execute("ALTER TABLE audit_log DROP CONSTRAINT reject_workspace_collected")
        with self.assertRaises(ValueError):
            collect_workspace_scan_target(db, 1, job, target['id'], actor,
                                          collector=lambda *_: {22: 'open'})
        evidence = collect_workspace_scan_target(db, 1, job, target['id'], actor, collector=fake_probe)
        self.assertEqual(evidence, {'method': 'tcp_connect', 'provenance': 'workspace_active_scan', 'ports': [
            {'port': 22, 'status': 'closed'}, {'port': 443, 'status': 'open'}]})
        with self.assertRaises(HTTPException) as replay:
            collect_workspace_scan_target(db, 1, job, target['id'], actor, collector=fake_probe)
        self.assertEqual(replay.exception.status_code, 409)
        self.assertEqual(get_workspace_scan(db, 2, other_job, 20)['targets'][0]['evidence'], None)
        remaining = get_workspace_scan(db, 1, job, 10)['targets'][1]
        collect_workspace_scan_target(db, 1, job, remaining['id'], actor, collector=fake_probe)
        self.assertEqual(get_workspace_scan(db, 1, job, 10)['status'], 'completed')

    def test_workspace_scan_locks_authorization_and_target_during_probe(self):
        db = self.prepare_inventory()
        self.migrate()
        pending_sql = (Path(__file__).resolve().parents[1] /
                       'migrations/0034_ipam_workspace_scans.sql').read_text(encoding='utf-8')
        with self.root.cursor() as cur:
            cur.execute(pending_sql)
            cur.execute("""INSERT INTO hunt_operations(id,created_by) VALUES (101,10);
                INSERT INTO mission_hunts(mission_id,hunt_id,is_workspace) VALUES (1,101,true);
                INSERT INTO ipam_entries(network,network_location,origin_mission_id)
                VALUES ('198.51.100.10','Site',1) RETURNING id""")
            entry = cur.fetchone()[0]
        actor = {'id': 11, 'name': 'Member', 'email': 'member@example.invalid'}
        job = create_workspace_scan(db, 1, actor, [entry], [80])
        target = get_workspace_scan(db, 1, job, 11)['targets'][0]['id']
        started, release = threading.Event(), threading.Event()
        def fake_probe(ip, ports, timeout):
            started.set()
            if not release.wait(5):
                raise TimeoutError("test synchronization timed out")
            return {80: 'open'}
        def change_entry():
            with self.connect() as conn:
                with conn.cursor() as cur:
                    cur.execute("UPDATE ipam_entries SET do_not_scan=true WHERE id=%s", (entry,))
        def revoke_member():
            with self.connect() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT id FROM missions WHERE id=1 FOR UPDATE")
                    cur.execute("DELETE FROM mission_members WHERE mission_id=1 AND analyst_id=11")
        with ThreadPoolExecutor(max_workers=3) as pool:
            scan = pool.submit(collect_workspace_scan_target, db, 1, job, target, actor,
                               collector=fake_probe)
            self.assertTrue(started.wait(5))
            entry_write = pool.submit(change_entry)
            revoke = pool.submit(revoke_member)
            try:
                time.sleep(0.2)
                self.assertFalse(entry_write.done())
                self.assertFalse(revoke.done())
            finally:
                release.set()
            self.assertEqual(scan.result(timeout=5)['ports'][0]['status'], 'open')
            entry_write.result(timeout=5)
            revoke.result(timeout=5)

    def test_workspace_passive_discovery_scopes_source_inventory_and_audit(self):
        db = self.prepare_inventory()
        self.migrate()
        actor = {'id': 10, 'name': 'Actor', 'email': 'actor@example.invalid'}
        other_actor = {'id': 20, 'name': 'Other', 'email': 'other@example.invalid'}
        with self.root.cursor() as cur:
            cur.execute("""ALTER TABLE mission_hunts ADD id serial PRIMARY KEY;
                ALTER TABLE analyst_profiles ADD is_active boolean DEFAULT true;
                INSERT INTO analyst_profiles(id,email) VALUES
                    (10,'actor@example.invalid'),(20,'other@example.invalid'),(99,'viewer@example.invalid');
                CREATE TABLE external_data_sources(id integer PRIMARY KEY, source_type text, enabled boolean);
                INSERT INTO external_data_sources VALUES
                    (100,'elasticsearch',true),(101,'elasticsearch',false),(200,'elasticsearch',true);
                INSERT INTO hunt_operations(id,created_by) VALUES (101,10),(102,20);
                INSERT INTO mission_hunts(mission_id,hunt_id,is_workspace) VALUES (1,101,true),(2,102,true);
                INSERT INTO ipam_entries(network,network_location,origin_mission_id)
                VALUES ('198.51.100.0/24','Site',1),('198.51.100.0/24','Site',2),
                       ('198.51.100.0/24','Site',NULL) RETURNING id""")
            one, two, global_scope = [row[0] for row in cur.fetchall()]
        class FakeSource:
            def __init__(self, source_id):
                self.source_id = source_id
                self.is_configured = True
        class FakeManager:
            def __init__(self):
                self.sources = {i: FakeSource(i) for i in (100, 101, 200)}
            def get_source(self, source_id):
                return self.sources.get(source_id)
            def get_es_sources(self):
                return list(self.sources.values())
        class FakeAgent:
            def __init__(self, rows, partial=False, errors=False):
                self.rows, self.partial, self.failed = rows, partial, errors
                self.calls = []
            async def discover(self, source, **kwargs):
                self.calls.append((source.source_id, kwargs))
                result = DiscoveryResults()
                result.extend(self.rows)
                if self.partial:
                    result.truncations.append({'reason': 'test_limit'})
                if self.failed:
                    result.errors.append({'reason': 'test_failure'})
                return result
        manager = FakeManager()
        agent = FakeAgent([{'ip_address': '198.51.100.10', 'times_seen': 3,
                            'first_seen': '2026-01-01T00:00:00Z', 'last_seen': '2026-01-02T00:00:00Z'}])
        def collect(mission, user, source, scopes, collector=agent):
            return asyncio.run(collect_workspace_passive(db, manager, mission, user, source, scopes,
                                                         agent=collector))
        with self.assertRaises(HTTPException) as pending:
            collect(1, actor, 100, [one])
        self.assertEqual(pending.exception.status_code, 503)
        backend = Path(__file__).resolve().parents[1]
        with self.root.cursor() as cur:
            cur.execute((backend / 'migrations/0033_hunt_workspace_data_sources.sql').read_text(encoding='utf-8'))
            cur.execute((backend / 'migrations/0035_ipam_workspace_passive.sql').read_text(encoding='utf-8'))
            cur.execute("""INSERT INTO hunt_workspace_data_sources(workspace_link_id,source_id)
                SELECT id, 100 FROM mission_hunts WHERE mission_id=1
                UNION ALL SELECT id, 101 FROM mission_hunts WHERE mission_id=1
                UNION ALL SELECT id, 200 FROM mission_hunts WHERE mission_id=2""")
            cur.execute("ALTER TABLE ipam_workspace_passive_observations DISABLE TRIGGER ipam_workspace_passive_observation_scope")
        with self.assertRaises(HTTPException) as incomplete:
            collect(1, actor, 100, [one])
        self.assertEqual(incomplete.exception.status_code, 503)
        with self.root.cursor() as cur:
            cur.execute("ALTER TABLE ipam_workspace_passive_observations ENABLE TRIGGER ipam_workspace_passive_observation_scope")
        for source in (101, 200):
            with self.assertRaises(HTTPException):
                collect(1, actor, source, [one])
        for scopes in ([two], [global_scope], [one, one]):
            with self.assertRaises(ValueError):
                collect(1, actor, 100, scopes)
        with self.assertRaises(HTTPException):
            collect(1, {'id': 99}, 100, [one])
        self.assertEqual(agent.calls, [])
        out_of_scope = FakeAgent([{'ip_address': '203.0.113.1', 'times_seen': 1}])
        with self.assertRaises(ValueError):
            collect(1, actor, 100, [one], out_of_scope)
        failed = FakeAgent([], errors=True)
        with self.assertRaises(RuntimeError):
            collect(1, actor, 100, [one], failed)
        class InvalidatingAgent(FakeAgent):
            async def discover(self, source, **kwargs):
                result = await super().discover(source, **kwargs)
                source.is_configured = False
                return result
        with self.assertRaises(HTTPException) as changed:
            collect(1, actor, 100, [one], InvalidatingAgent(agent.rows))
        self.assertEqual(changed.exception.status_code, 409)
        manager.sources[100].is_configured = True
        with self.root.cursor() as cur:
            cur.execute("""ALTER TABLE audit_log ADD CONSTRAINT reject_passive_audit
                           CHECK (action <> 'workspace_ipam_passive_collected') NOT VALID""")
        with self.assertRaises(psycopg2.Error):
            collect(1, actor, 100, [one])
        with self.root.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM ipam_workspace_passive_runs")
            self.assertEqual(cur.fetchone()[0], 0)
            cur.execute("SELECT COUNT(*) FROM ipam_workspace_passive_observations")
            self.assertEqual(cur.fetchone()[0], 0)
            cur.execute("ALTER TABLE audit_log DROP CONSTRAINT reject_passive_audit")
        result = collect(1, actor, 100, [one])
        self.assertEqual(result['observation_count'], 1)
        self.assertEqual(agent.calls[-1][1]['allowed_networks'], ['198.51.100.0/24'])
        run = get_workspace_passive_run(db, 1, result['run_id'], 10)
        self.assertEqual(run['origin_mission_id'], 1)
        self.assertEqual(run['scope_entries'], [{'entry_id': one, 'network': '198.51.100.0/24'}])
        self.assertEqual(run['observations'][0]['ip_address'], '198.51.100.10')
        self.assertIsNone(get_workspace_passive_run(db, 2, result['run_id'], 20))
        partial = collect(2, other_actor, 200, [two], FakeAgent(agent.rows, partial=True))
        self.assertEqual(partial['completeness'], 'partial')
        self.assertEqual(get_workspace_passive_run(db, 2, partial['run_id'], 20)['observations'][0]['origin_mission_id'], 2)
        with self.root.cursor() as cur:
            with self.assertRaises(psycopg2.Error):
                cur.execute("DELETE FROM external_data_sources WHERE id=100")
            with self.assertRaises(psycopg2.Error):
                cur.execute("""INSERT INTO ipam_workspace_passive_observations
                    (run_id,origin_mission_id,source_id,ip_address,times_seen)
                    VALUES (%s,1,100,'203.0.113.1',1)""", (result['run_id'],))
            with self.assertRaises(psycopg2.Error):
                cur.execute("""INSERT INTO ipam_workspace_passive_runs
                    (origin_mission_id,source_id,collected_by,scope_entries,scope_networks,time_range,completeness)
                    VALUES (1,100,10,%s,%s,'7d','complete')""",
                    (Json([{'entry_id': two, 'network': '198.51.100.0/24'}]), Json(['198.51.100.0/24'])))
        started, release = threading.Event(), threading.Event()
        class SlowAgent(FakeAgent):
            async def discover(self, source, **kwargs):
                started.set()
                if not await asyncio.to_thread(release.wait, 5):
                    raise TimeoutError("test synchronization timed out")
                return await super().discover(source, **kwargs)
        def revoke_source():
            with self.connect() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT id FROM missions WHERE id=1 FOR UPDATE")
                    cur.execute("DELETE FROM hunt_workspace_data_sources WHERE source_id=100")
        with ThreadPoolExecutor(max_workers=2) as pool:
            collecting = pool.submit(collect, 1, actor, 100, [one], SlowAgent(agent.rows))
            self.assertTrue(started.wait(5))
            revoking = pool.submit(revoke_source)
            try:
                time.sleep(0.2)
                self.assertFalse(revoking.done())
            finally:
                release.set()
            self.assertEqual(collecting.result(timeout=5)['observation_count'], 1)
            revoking.result(timeout=5)
        historical = get_workspace_passive_run(db, 1, result['run_id'], 10)
        self.assertEqual(historical['source_id'], 100)
        self.assertEqual(historical['observations'][0]['ip_address'], '198.51.100.10')
        with self.assertRaises(HTTPException) as revoked:
            collect(1, actor, 100, [one])
        self.assertEqual(revoked.exception.status_code, 403)

    def test_global_config_and_credential_writes_authorize_hunt_origins(self):
        db = self.prepare_inventory()
        with self.root.cursor() as cur:
            cur.execute("""CREATE TABLE ipam_managed_devices
                (id serial PRIMARY KEY, ipam_entry_id integer REFERENCES ipam_entries(id),
                 credential_id integer);
                CREATE TABLE ipam_device_config_snapshots (
                    id serial PRIMARY KEY, ipam_entry_id integer REFERENCES ipam_entries(id),
                    managed_device_id integer, source_type text, vendor text, model text,
                    os_version text, notes text, config_text text, config_hash text,
                    parse_status text, parse_errors jsonb, parsed_data jsonb, size_bytes integer,
                    captured_by text, captured_at timestamptz DEFAULT now());
                CREATE TABLE ipam_credentials (
                    id serial PRIMARY KEY, name text, description text, cred_type text,
                    username text, metadata jsonb, created_by text, created_at timestamptz DEFAULT now(),
                    updated_at timestamptz DEFAULT now(), secret_encrypted text, extra_encrypted text);
                CREATE TABLE ipam_entry_credentials (
                    id serial PRIMARY KEY, ipam_entry_id integer REFERENCES ipam_entries(id),
                    credential_id integer REFERENCES ipam_credentials(id), purpose text,
                    created_at timestamptz DEFAULT now(), UNIQUE(ipam_entry_id,credential_id,purpose));
                INSERT INTO ipam_credentials(name,cred_type) VALUES ('synthetic','api'),('second','api')""")
        actor = {'id': 10, 'name': 'Synthetic actor', 'email': 'actor@example.invalid'}
        self.assertTrue(db.assign_credential_to_entry(1, 1, actor=actor, audit_action=True))
        self.assertIsNotNone(db.create_ipam_config_snapshot(1, 'upload', 'synthetic config'))
        self.assertEqual(len(db.get_entry_credentials(1)), 1)
        self.migrate()
        with self.root.cursor() as cur:
            cur.execute("""INSERT INTO ipam_entries(network,network_location,system_name,origin_mission_id)
                VALUES ('192.0.2.10','Synthetic site','hunt',1) RETURNING id""")
            hunt = cur.fetchone()[0]
            cur.execute("INSERT INTO ipam_managed_devices(ipam_entry_id,credential_id) VALUES (%s,2) RETURNING id", (hunt,))
            device = cur.fetchone()[0]
            cur.execute("""INSERT INTO ipam_entry_credentials(ipam_entry_id,credential_id,purpose)
                VALUES (%s,1,'config_pull')""", (hunt,))
        self.assertIsNone(db.clone_ipam_entry(hunt, cloned_by=actor['name']))
        self.assertIsNone(db.clone_ipam_entry(1, cloned_by=actor['name']))
        with self.assertRaises(HTTPException):
            db.create_ipam_config_snapshot(hunt, 'upload', 'private')
        with self.assertRaises(ValueError):
            db.create_ipam_config_snapshot(1, 'pull', 'private', managed_device_id=device)
        with self.assertRaises(HTTPException):
            IPAMAdvancedService(db).upload_config_snapshot(hunt, 'private')
        with self.assertRaises(HTTPException):
            IPAMAdvancedService(db).pull_config_snapshot(hunt)
        self.assertIsNotNone(IPAMAdvancedService(db).upload_config_snapshot(hunt, 'workspace', actor=actor))
        with self.assertRaises(HTTPException):
            db.assign_credential_to_entry(hunt, 2, actor={'id': 99}, audit_action=True)
        with self.assertRaises(HTTPException):
            db.unassign_credential_from_entry(hunt, 1, actor={'id': 99})
        self.assertEqual(db.get_entry_credentials(hunt)[0]['origin_mission_id'], 1)
        self.assertIsNone(db.resolve_credential_secret(hunt))
        self.assertEqual({row['id'] for row in db.get_credential_devices(1)}, {1, hunt})
        self.assertEqual(db.list_ipam_credentials()[1]['assigned_device_count'], 2)
        for credential_id in (1, 2):
            with self.assertRaises(HTTPException) as denied:
                db.update_ipam_credential(credential_id, name='blocked', actor={'id': 99}, audit_action=True)
            self.assertEqual(denied.exception.status_code, 403)
            with self.assertRaises(HTTPException) as denied:
                db.delete_ipam_credential(credential_id, actor={'id': 99}, audit_action=True)
            self.assertEqual(denied.exception.status_code, 403)
        with self.root.cursor() as cur:
            cur.execute("UPDATE ipam_managed_devices SET credential_id=NULL WHERE id=%s", (device,))
            cur.execute("""ALTER TABLE audit_log ADD CONSTRAINT reject_new_credential
                CHECK (details->>'credential_id' IS DISTINCT FROM '2') NOT VALID""")
        with self.assertRaises(Exception):
            db.assign_credential_to_entry(1, 2, actor=actor, audit_action=True)
        with self.assertRaises(Exception):
            db.update_ipam_credential(2, name='changed', actor=actor, audit_action=True)
        with self.assertRaises(Exception):
            db.delete_ipam_credential(2, actor=actor, audit_action=True)
        with self.root.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM ipam_entry_credentials WHERE ipam_entry_id=1 AND credential_id=2")
            self.assertEqual(cur.fetchone()[0], 0)
            cur.execute("SELECT name FROM ipam_credentials WHERE id=2")
            self.assertEqual(cur.fetchone()[0], 'second')
            cur.execute("SELECT COUNT(*) FROM ipam_entry_credentials WHERE ipam_entry_id=%s", (hunt,))
            self.assertEqual(cur.fetchone()[0], 1)
            cur.execute("SELECT COUNT(*) FROM ipam_device_config_snapshots")
            self.assertEqual(cur.fetchone()[0], 2)
        source = (Path(__file__).resolve().parents[1] / 'main.py').read_text(encoding='utf-8')
        names = {'upload_ipam_device_config', 'pull_ipam_device_configs', 'clone_ipam_entry'}
        nodes = [n for n in ast.parse(source).body
                 if isinstance(n, ast.AsyncFunctionDef) and n.name in names]
        for node in nodes:
            node.decorator_list = []
        module = ast.Module(body=[ast.ImportFrom(module='__future__', names=[
            ast.alias(name='annotations')], level=0)] + nodes, type_ignores=[])
        ast.fix_missing_locations(module)
        env = dict(vars(models))
        env.update(db=db, ipam_advanced_service=IPAMAdvancedService(db), Cookie=Cookie,
                   HTTPException=HTTPException, JSONResponse=JSONResponse, datetime=datetime,
                   get_current_user=lambda _: SimpleNamespace(analyst_id=10, analyst_name=actor['name'], email=actor['email']),
                   require_ipam_discovery_manager=lambda _: None, logger=logging.getLogger('config-scope-test'))
        exec(compile(module, 'config-scope-test', 'exec'), env)
        async def exercise_routes():
            uploaded_hunt = await env['upload_ipam_device_config'](
                models.IPAMConfigUploadRequest(ipam_entry_id=hunt, config_text='workspace'), session_token='x')
            self.assertTrue(uploaded_hunt['snapshot_id'])
            with self.assertRaises(HTTPException) as denied:
                await env['clone_ipam_entry'](hunt, session_token='x')
            self.assertEqual(denied.exception.status_code, 404)
            uploaded = await env['upload_ipam_device_config'](
                models.IPAMConfigUploadRequest(ipam_entry_id=1, config_text='global'), session_token='x')
            self.assertTrue(uploaded['snapshot_id'])
            pulled = await env['pull_ipam_device_configs'](
                models.IPAMConfigPullRequest(include_device_ids=[1, hunt]), session_token='x')
            self.assertEqual(pulled['created_count'], 2)
            self.assertEqual(pulled['failed'], [])
        asyncio.run(exercise_routes())

    def test_global_interface_crud_export_and_parent_revalidation(self):
        import openpyxl
        db = self.prepare_inventory()
        with self.root.cursor() as cur:
            cur.execute("""CREATE TABLE ipam_device_interfaces (
                id serial PRIMARY KEY, parent_entry_id integer REFERENCES ipam_entries(id),
                interface_name text, sub_interface text, ip_address text, subnet_mask text,
                vlan integer, description text CHECK (description IS DISTINCT FROM 'rejected'),
                admin_status text, created_at timestamptz DEFAULT now());
                CREATE TABLE ipam_device_interfaces_enriched (
                id serial PRIMARY KEY, ipam_entry_id integer REFERENCES ipam_entries(id),
                interface_name text, ip_address text, subnet_mask text, vlan integer,
                native_vlan integer, description text, admin_status text, oper_status text,
                mac_address text, ifindex integer, last_seen timestamptz DEFAULT now());
                INSERT INTO ipam_device_interfaces(parent_entry_id,interface_name)
                    VALUES (1,'legacy') RETURNING id""")
            legacy = cur.fetchone()[0]
            cur.execute("""INSERT INTO ipam_device_interfaces_enriched(ipam_entry_id,interface_name)
                           VALUES (1,'legacy-enriched') RETURNING id""")
            enriched = cur.fetchone()[0]
        self.assertEqual(len(db.get_device_interfaces(1)), 2)
        self.assertTrue(db.update_device_interface(legacy, description='legacy update'))
        self.assertTrue(db.update_device_interface(-enriched, description='enriched update'))
        legacy_created = db.create_device_interface(1, 'legacy-created')
        self.assertTrue(db.delete_device_interface(legacy_created))
        self.migrate()
        with self.root.cursor() as cur:
            cur.execute("""INSERT INTO ipam_entries(network,network_location,system_name,origin_mission_id)
                           VALUES ('192.0.2.10','Synthetic site','hunt secret',1) RETURNING id""")
            hunt = cur.fetchone()[0]
            cur.execute("""INSERT INTO ipam_device_interfaces(parent_entry_id,interface_name,description)
                           VALUES (%s,'hunt-manual','unchanged') RETURNING id""", (hunt,))
            hunt_manual = cur.fetchone()[0]
            cur.execute("""INSERT INTO ipam_device_interfaces_enriched(ipam_entry_id,interface_name,description)
                           VALUES (%s,'hunt-enriched','unchanged') RETURNING id""", (hunt,))
            hunt_enriched = cur.fetchone()[0]

        actor = {'id': 10, 'name': 'Synthetic', 'email': 'actor@example.invalid'}
        self.assertEqual(len(db.get_device_interfaces(hunt)), 2)
        self.assertEqual(len(db.get_interfaces_enriched(hunt, global_only=False)), 1)
        self.assertEqual({i["parent_entry_id"] for i in db.get_all_device_interfaces()}, {1, hunt})
        self.assertEqual({i["parent_entry_id"] for i in db.get_all_device_interfaces(global_only=True)}, {1})
        with self.assertRaises(HTTPException):
            db.create_device_interface(hunt, 'blocked', actor={'id': 99})
        with self.assertRaises(ValueError):
            db.upsert_interface_enriched(hunt, 'blocked')
        for iface in (hunt_manual, -hunt_enriched):
            with self.assertRaises(HTTPException):
                db.update_device_interface(iface, description='blocked', actor={'id': 99})
            with self.assertRaises(HTTPException):
                db.delete_device_interface(iface, actor={'id': 99})
        created = db.create_device_interface(hunt, 'authorized', actor=actor)
        self.assertTrue(db.delete_device_interface(created, actor=actor))
        with self.assertRaises(HTTPException) as unsupported:
            db.update_device_interface(-enriched, sub_interface='unsupported')
        self.assertEqual(unsupported.exception.status_code, 422)
        self.assertTrue(db.update_device_interface(-enriched, sub_interface='ignored', description='allowed'))
        with self.assertRaises(Exception):
            db.update_device_interface(legacy, description='rejected')

        source = (Path(__file__).resolve().parents[1] / 'main.py').read_text(encoding='utf-8')
        names = {'get_all_device_interfaces_endpoint', 'get_device_interfaces',
                 'create_device_interface', 'update_device_interface_endpoint',
                 'delete_device_interface_endpoint', 'export_ipam_excel'}
        nodes = [n for n in ast.parse(source).body
                 if isinstance(n, ast.AsyncFunctionDef) and n.name in names]
        for n in nodes:
            n.decorator_list = []
        module = ast.Module(body=[ast.ImportFrom(module='__future__', names=[
            ast.alias(name='annotations')], level=0)] + nodes, type_ignores=[])
        ast.fix_missing_locations(module)
        env = dict(vars(models))
        env.update(db=db, get_current_user=lambda token: SimpleNamespace(analyst_id=10, analyst_name='Synthetic', email='actor@example.invalid') if token else None,
                   Cookie=Cookie, HTTPException=HTTPException, StreamingResponse=StreamingResponse,
                   datetime=datetime, logger=logging.getLogger('interface-scope-test'))
        exec(compile(module, 'interface-scope-test', 'exec'), env)
        app = FastAPI()
        for path, name, method in [
            ('/api/ipam/all-interfaces', 'get_all_device_interfaces_endpoint', 'GET'),
            ('/api/ipam/{entry_id}/interfaces', 'get_device_interfaces', 'GET'),
            ('/api/ipam/{entry_id}/interfaces', 'create_device_interface', 'POST'),
            ('/api/ipam/interfaces/{iface_id}', 'update_device_interface_endpoint', 'PUT'),
            ('/api/ipam/interfaces/{iface_id}', 'delete_device_interface_endpoint', 'DELETE'),
            ('/api/ipam/export', 'export_ipam_excel', 'GET')]:
            app.add_api_route(path, env[name], methods=[method])
        with TestClient(app, cookies={'session_token': 'test'}) as client:
            self.assertEqual(len(client.get(f'/api/ipam/{hunt}/interfaces').json()), 2)
            self.assertEqual(client.post(f'/api/ipam/{hunt}/interfaces', json={'interface_name': 'x'}).status_code, 200)
            all_rows = client.get('/api/ipam/all-interfaces').json()
            self.assertEqual({i["parent_entry_id"] for i in all_rows}, {1, hunt})
            for fmt in ('json', 'csv', 'xlsx'):
                response = client.get('/api/ipam/export', params={'format': fmt})
                self.assertEqual(response.status_code, 200, response.text if fmt != 'xlsx' else '')
                if fmt == 'xlsx':
                    workbook = openpyxl.load_workbook(io.BytesIO(response.content), read_only=True)
                    values = list(workbook['IPAM Entries'].values)
                    interfaces = list(workbook['Device Interfaces'].values)
                    workbook.close()
                    self.assertIn('hunt secret', str(values))
                    self.assertIn('hunt-', str(interfaces))
                    self.assertIn('Entry ID', values[0])
                    self.assertIn('Origin Mission ID', values[0])
                    interface_origin_col = interfaces[0].index('Origin Mission ID')
                    interface_name_col = interfaces[0].index('Interface Name')
                    origins = {row[interface_name_col]: row[interface_origin_col] for row in interfaces[1:]}
                    self.assertEqual(origins['hunt-manual'], 1)
                    self.assertEqual(origins['hunt-enriched'], 1)
                    self.assertIsNone(origins['legacy'])
                else:
                    self.assertIn('hunt secret', response.text)
                    self.assertIn('origin_mission_id' if fmt == 'json' else 'Origin Mission ID', response.text)

        reached, release = threading.Event(), threading.Event()
        original_lock = database_module._lock_ipam_entry_for_write
        def delayed_lock(cursor, entry_id, actor, mission_id=None):
            reached.set()
            if not release.wait(5):
                raise TimeoutError("test synchronization timed out")
            return original_lock(cursor, entry_id, actor, mission_id)
        with patch.object(database_module, '_lock_ipam_entry_for_write', delayed_lock):
            with ThreadPoolExecutor(max_workers=1) as pool:
                future = pool.submit(db.update_device_interface, legacy, description='race write')
                self.assertTrue(reached.wait(5))
                try:
                    with self.root.cursor() as cur:
                        cur.execute("UPDATE ipam_device_interfaces SET parent_entry_id=%s WHERE id=%s", (hunt, legacy))
                finally:
                    release.set()
                self.assertFalse(future.result(timeout=5))
        with self.root.cursor() as cur:
            cur.execute("SELECT description FROM ipam_device_interfaces WHERE id=%s", (legacy,))
            self.assertEqual(cur.fetchone()[0], 'legacy update')
            cur.execute("SELECT description FROM ipam_device_interfaces WHERE id=%s", (hunt_manual,))
            self.assertEqual(cur.fetchone()[0], 'unchanged')
            cur.execute("SELECT description FROM ipam_device_interfaces_enriched WHERE id=%s", (hunt_enriched,))
            self.assertEqual(cur.fetchone()[0], 'unchanged')

    def test_interface_export_projection_preserves_each_parent_origin(self):
        db = self.prepare_inventory()
        with self.root.cursor() as cur:
            cur.execute("""CREATE TABLE ipam_device_interfaces (
                id serial PRIMARY KEY, parent_entry_id integer REFERENCES ipam_entries(id),
                interface_name text, sub_interface text, ip_address text, subnet_mask text,
                vlan integer, description text, admin_status text, created_at timestamptz DEFAULT now());
                CREATE TABLE ipam_device_interfaces_enriched (
                id serial PRIMARY KEY, ipam_entry_id integer REFERENCES ipam_entries(id),
                interface_name text, ip_address text, subnet_mask text, vlan integer,
                native_vlan integer, description text, admin_status text, oper_status text,
                mac_address text, last_seen timestamptz DEFAULT now());
                INSERT INTO ipam_device_interfaces(parent_entry_id,interface_name) VALUES (1,'global-manual');
                INSERT INTO ipam_device_interfaces_enriched(ipam_entry_id,interface_name) VALUES (1,'global-enriched')""")
        legacy = db.get_all_device_interfaces()
        self.assertEqual({row['interface_name'] for row in legacy}, {'global-manual', 'global-enriched'})
        self.assertTrue(all('origin_mission_id' in row and row['origin_mission_id'] is None for row in legacy))
        self.migrate()
        with self.root.cursor() as cur:
            cur.execute("""INSERT INTO ipam_entries(network,network_location,origin_mission_id)
                VALUES ('192.0.2.10','Synthetic site',1),('192.0.2.10','Synthetic site',2)
                RETURNING id""")
            one, two = [row[0] for row in cur.fetchall()]
            cur.execute("""INSERT INTO ipam_device_interfaces(parent_entry_id,interface_name)
                VALUES (%s,'one-manual'),(%s,'two-manual')""", (one, two))
            cur.execute("""INSERT INTO ipam_device_interfaces_enriched(ipam_entry_id,interface_name)
                VALUES (%s,'one-enriched'),(%s,'two-enriched')""", (one, two))
        rows = db.get_all_device_interfaces()
        by_name = {row['interface_name']: row for row in rows}
        for name, origin, parent in [('global-manual', None, 1), ('global-enriched', None, 1),
                                     ('one-manual', 1, one), ('one-enriched', 1, one),
                                     ('two-manual', 2, two), ('two-enriched', 2, two)]:
            self.assertEqual((by_name[name]['parent_entry_id'], by_name[name]['origin_mission_id']),
                             (parent, origin))
        self.assertLess(by_name['one-enriched']['id'], 0)
        self.assertGreater(by_name['one-manual']['id'], 0)
        self.assertEqual({row['interface_name'] for row in db.get_all_device_interfaces(global_only=True)},
                         {'global-manual', 'global-enriched'})
        self.assertEqual({row['origin_mission_id'] for row in db.get_device_interfaces(one)}, {1})

    def test_global_topology_filters_historical_relations_and_blocks_writes(self):
        db = self.prepare_inventory()
        with self.root.cursor() as cur:
            cur.execute("""
                CREATE TABLE ipam_device_interfaces (
                    id serial PRIMARY KEY, parent_entry_id integer, interface_name text,
                    sub_interface text, ip_address text, subnet_mask text, vlan integer,
                    description text, admin_status text, created_at timestamptz DEFAULT now());
                CREATE TABLE ipam_device_interfaces_enriched (
                    id serial PRIMARY KEY, ipam_entry_id integer, interface_name text,
                    ip_address text, subnet_mask text, vlan integer, native_vlan integer,
                    description text, admin_status text, oper_status text, mac_address text,
                    last_seen timestamptz DEFAULT now(), ifindex integer);
                CREATE TABLE ipam_physical_links (
                    id serial PRIMARY KEY, src_ipam_entry_id integer, src_interface text,
                    dst_ipam_entry_id integer, dst_interface text, evidence_type text,
                    confidence float, first_seen timestamptz DEFAULT now(), last_seen timestamptz DEFAULT now(),
                    active boolean DEFAULT true, metadata jsonb, updated_at timestamptz DEFAULT now(),
                    UNIQUE(src_ipam_entry_id, src_interface, dst_ipam_entry_id, dst_interface, evidence_type));
                CREATE TABLE ipam_device_candidates (
                    id serial PRIMARY KEY, host text, name text, device_type text, confidence float,
                    source text, evidence jsonb, status text, ipam_entry_id integer,
                    first_seen timestamptz DEFAULT now(), last_seen timestamptz DEFAULT now());
                CREATE TABLE ipam_credentials (id integer PRIMARY KEY, name text, cred_type text);
                CREATE TABLE ipam_managed_devices (
                    id serial PRIMARY KEY, ipam_entry_id integer, credential_id integer, name text);
                CREATE TABLE ipam_device_arp_entries (
                    id serial PRIMARY KEY, managed_device_id integer, ipam_entry_id integer,
                    ip text, last_seen timestamptz DEFAULT now());
                CREATE TABLE ipam_device_config_snapshots (
                    id serial PRIMARY KEY, ipam_entry_id integer, managed_device_id integer,
                    source_type text, vendor text, model text, os_version text, config_text text,
                    config_hash text, parse_status text, parse_errors jsonb, parsed_data jsonb,
                    size_bytes integer, captured_by text, captured_at timestamptz DEFAULT now());
                INSERT INTO ipam_entries (network, network_location, system_name)
                    VALUES ('192.0.2.11', 'Synthetic site', 'global peer') RETURNING id;
            """)
            peer = cur.fetchone()[0]
            cur.execute("INSERT INTO ipam_device_interfaces(parent_entry_id, interface_name) VALUES (1, 'legacy')")
        self.assertEqual(len(db.get_all_device_interfaces(global_only=True)), 1)
        self.migrate()
        with self.root.cursor() as cur:
            cur.execute("""INSERT INTO ipam_entries (network, network_location, system_name, origin_mission_id)
                           VALUES ('192.0.2.10', 'Synthetic site', 'private metadata', 1) RETURNING id""")
            hunt = cur.fetchone()[0]
            cur.execute("""INSERT INTO ipam_device_interfaces(parent_entry_id, interface_name)
                           VALUES (%s, 'private-interface')""", (hunt,))
            cur.execute("""INSERT INTO ipam_device_interfaces_enriched(ipam_entry_id, interface_name)
                           VALUES (%s, 'private-enriched')""", (hunt,))
            cur.execute("""INSERT INTO ipam_physical_links
                           (src_ipam_entry_id, src_interface, dst_ipam_entry_id, dst_interface, evidence_type)
                           VALUES (1, 'global', %s, 'peer', 'lldp'),
                                  (1, 'global', %s, 'private', 'lldp')""", (peer, hunt))
            cur.execute("""INSERT INTO ipam_device_candidates
                (host, name, source, status, ipam_entry_id, evidence)
                VALUES ('192.0.2.12', 'safe', 'topology_neighbor', 'new', NULL, '{"local_entry_id":1}'),
                       ('192.0.2.10', 'private candidate', 'topology_neighbor', 'new', %s, '{"local_entry_id":1}'),
                       ('192.0.2.13', 'private observer', 'topology_neighbor', 'new', NULL, %s)""",
                        (hunt, Json({"local_entry_id": hunt})))
            cur.execute("""INSERT INTO ipam_managed_devices(ipam_entry_id, name)
                           VALUES (1, 'global'), (%s, 'private') RETURNING id""", (hunt,))
            global_device, hunt_device = [r[0] for r in cur.fetchall()]
            cur.execute("""INSERT INTO ipam_device_arp_entries(managed_device_id, ipam_entry_id, ip)
                           VALUES (%s, 1, '192.0.2.10'), (%s, %s, '192.0.2.10'),
                                  (%s, 1, '192.0.2.10')""",
                        (global_device, global_device, hunt, hunt_device))
            cur.execute("""INSERT INTO ipam_device_config_snapshots
                           (ipam_entry_id, managed_device_id, config_text)
                           VALUES (1, %s, 'global'), (%s, %s, 'private asset'),
                                  (1, %s, 'private device') RETURNING id""",
                        (global_device, hunt, global_device, hunt_device))
            global_snapshot, hunt_snapshot, hunt_device_snapshot = [r[0] for r in cur.fetchall()]

        entries = db.get_all_ipam_entries_basic(global_only=True)
        links = db.get_physical_links(global_only=True)
        interfaces = db.get_all_device_interfaces(global_only=True)
        candidates = db.get_recent_topology_neighbor_candidates()
        self.assertEqual({e["id"] for e in entries}, {1, peer})
        self.assertEqual(len(links), 1)
        self.assertEqual([i["interface_name"] for i in interfaces], ["legacy"])
        self.assertEqual(db.get_interfaces_enriched(hunt, global_only=True), [])
        self.assertEqual({c["name"] for c in candidates}, {"safe", "private observer"})
        graph = build_layered_topology("l1", entries, links, interfaces, {}, candidates)
        self.assertNotIn("private", json.dumps(graph, default=str))
        fallback = asyncio.run(_build_ipam_only_topology(db))
        self.assertEqual(fallback["links"], [])
        self.assertNotIn("private metadata", json.dumps(fallback))
        self.assertEqual([d["id"] for d in db.list_managed_devices()], [global_device])
        self.assertIsNone(db.get_managed_device(hunt_device))
        self.assertEqual(len(db.get_managed_device_arp(global_device)), 1)
        self.assertEqual(db.get_managed_device_arp(hunt_device), [])
        self.assertEqual([s["id"] for s in db.get_managed_device_snapshots(global_device)], [global_snapshot])
        self.assertEqual([s["id"] for s in db.get_device_config_snapshots(1)], [global_snapshot])
        self.assertEqual(db.get_config_snapshot(global_snapshot)["id"], global_snapshot)
        self.assertIsNone(db.get_config_snapshot(hunt_snapshot))
        self.assertIsNone(db.get_config_snapshot(hunt_device_snapshot))
        with self.assertRaises(Exception):
            db.upsert_physical_link(1, 'new', hunt, 'private', 'lldp', global_only=True)
        with self.root.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM ipam_physical_links")
            self.assertEqual(cur.fetchone()[0], 2)

    def test_topology_snapshots_hide_unverified_history_after_origin_migration(self):
        db = self.prepare_inventory()
        with self.root.cursor() as cur:
            cur.execute("""CREATE TABLE ipam_topology_snapshots (
                id serial PRIMARY KEY, time_range text, node_count integer, link_count integer,
                known_count integer, discovered_count integer, external_filtered integer,
                snapshot_data jsonb, scanned_by text, created_at timestamptz DEFAULT now())""")
        payload = {"nodes": [{"id": "192.0.2.10", "label": "old"}], "links": []}
        old = db.save_topology_snapshot("7d", 1, 0, 1, 0, 0, payload)
        self.assertEqual(db.get_topology_snapshot(old)["id"], old)
        self.assertEqual(db.get_latest_topology_snapshot()["id"], old)
        self.migrate()
        self.assertIsNone(db.get_topology_snapshot(old))
        self.assertEqual(db.get_topology_snapshots(), [])
        self.assertIsNone(db.get_latest_snapshot_timestamp())
        verified = db.save_topology_snapshot("7d", 1, 0, 1, 0, 0, payload, global_scope_verified=True)
        self.assertEqual(db.get_latest_topology_snapshot()["id"], verified)
        self.assertEqual([s["id"] for s in db.get_topology_snapshots()], [verified])
        self.assertNotIn("_metis_topology_scope", db.get_topology_snapshot(verified)["snapshot_data"])
        self.assertIsNone(db.compare_topology_snapshots(old, verified))
        self.assertIsNotNone(db.compare_topology_snapshots(verified, verified))
        self.assertIsNotNone(db.get_latest_snapshot_timestamp())
        self.assertEqual(db.cleanup_old_snapshots(0), 1)
        with self.root.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM ipam_topology_snapshots")
            self.assertEqual(cur.fetchone()[0], 1)
            cur.execute("SELECT id FROM ipam_topology_snapshots")
            self.assertEqual(cur.fetchone()[0], old)

    def test_global_passive_acceptance_legacy_and_scoped_collisions(self):
        db = self.prepare_inventory()
        with self.root.cursor() as cur:
            cur.execute("""CREATE TABLE ipam_discoveries (
                id serial PRIMARY KEY, ip_address text, data_source_id integer,
                data_source_name text, suggested_fields jsonb DEFAULT '{}',
                enrichment jsonb DEFAULT '{}', status text DEFAULT 'pending',
                review_version integer DEFAULT 1, location_status text,
                network_location text, accepted_by text, accepted_at timestamp,
                accepted_network_location text, updated_at timestamp DEFAULT now());
                INSERT INTO ipam_discoveries(ip_address, data_source_id)
                VALUES ('198.51.100.1', 1) RETURNING id""")
            legacy = cur.fetchone()[0]
        result = db.accept_ipam_discovery(legacy, 1, "Analyst", {"network_location": "Site"})
        self.assertIsNotNone(result["ipam_entry_id"])
        self.migrate()
        with self.root.cursor() as cur:
            cur.execute("""INSERT INTO ipam_entries
                (network, network_location, mac_address, origin_mission_id)
                VALUES ('198.51.100.2', 'Site', '02:00:00:00:00:02', 1)
                RETURNING id""")
            hunt_id = cur.fetchone()[0]
            cur.execute("""INSERT INTO ipam_discoveries
                (ip_address, data_source_id, enrichment)
                VALUES ('198.51.100.2', 1,
                        '{"dhcp":{"mac_address":"02:00:00:00:00:02"}}')
                RETURNING id""")
            discovery_id = cur.fetchone()[0]
        result = db.accept_ipam_discovery(discovery_id, 1, "Analyst", {"network_location": "Site"})
        self.assertNotEqual(result["ipam_entry_id"], hunt_id)
        self.assertFalse(result.get("already_existed", False))
        with self.root.cursor() as cur:
            cur.execute("SELECT origin_mission_id FROM ipam_entries WHERE id=%s", (result["ipam_entry_id"],))
            self.assertIsNone(cur.fetchone()[0])
            cur.execute("""INSERT INTO ipam_discoveries(ip_address, data_source_id)
                           VALUES ('198.51.100.2', 2) RETURNING id""")
            second = cur.fetchone()[0]
        result2 = db.accept_ipam_discovery(second, 1, "Analyst", {"network_location": "Site"})
        self.assertEqual(result2["ipam_entry_id"], result["ipam_entry_id"])
        self.assertTrue(result2["already_existed"])
        with self.root.cursor() as cur:
            cur.execute("""ALTER TABLE ipam_entries ADD CONSTRAINT reject_discovered
                           CHECK (network <> '198.51.100.3')""")
            cur.execute("""INSERT INTO ipam_discoveries(ip_address,data_source_id)
                           VALUES ('198.51.100.3',1) RETURNING id""")
            failed = cur.fetchone()[0]
        with self.assertRaises(Exception):
            db.accept_ipam_discovery(failed, 1, "Analyst", {"network_location": "Site"})
        with self.root.cursor() as cur:
            cur.execute("SELECT status FROM ipam_discoveries WHERE id=%s", (failed,))
            self.assertEqual(cur.fetchone()[0], "pending")

    def test_managed_resolver_and_reference_writes_stay_global(self):
        db = self.prepare_inventory()
        service = IPAMAdvancedService(db)
        self.assertEqual(service._resolve_device_entry_id({"host": "192.0.2.10"}, {}), 1)
        self.migrate()
        with self.root.cursor() as cur:
            cur.execute("""INSERT INTO ipam_entries
                (network, network_location, system_name, mac_address, origin_mission_id)
                VALUES ('192.0.2.10', 'Synthetic site', 'hunt-only', '02:00:00:00:00:02', 1),
                       ('192.0.2.22', 'Synthetic site', 'hunt-device', '02:00:00:00:00:22', 1)
                RETURNING id""")
            hunt_duplicate, hunt_only = [row[0] for row in cur.fetchall()]
            cur.execute("""CREATE TABLE ipam_managed_devices (
                id serial PRIMARY KEY, name text, host text, platform text, transport text,
                port int, credential_id int, ipam_entry_id int, verify_tls boolean,
                pull_interval_minutes int, notes text, created_by text, updated_at timestamp);
                CREATE TABLE ipam_device_arp_entries (
                    managed_device_id int, ipam_entry_id int, ip text, mac text, interface text,
                    last_seen timestamp, active boolean,
                    UNIQUE(managed_device_id, ip, mac, interface));
                CREATE TABLE ipam_device_subnet_suggestions (
                    id serial PRIMARY KEY, managed_device_id int, observed_ip text, observed_mac text,
                    source_type text, observing_entry_id int, suggested_subnet_id int,
                    alternative_subnets jsonb, evidence jsonb, last_seen timestamp,
                    UNIQUE(managed_device_id, observed_ip, source_type));
                INSERT INTO ipam_entries(network,network_location,origin_mission_id)
                    VALUES ('192.0.2.0/24','Synthetic site',1);
                INSERT INTO ipam_entries(network,network_location)
                    VALUES ('192.0.2.0/24','Synthetic site') RETURNING id""")
            global_subnet = cur.fetchone()[0]
        self.assertEqual(service._resolve_device_entry_id({"host": "192.0.2.10"}, {}), 1)
        self.assertIsNone(service._resolve_device_entry_id({"host": "192.0.2.22"}, {}))
        self.assertIsNone(service._resolve_device_entry_id({"host": "", "name": "hunt-device"}, {}))
        self.assertEqual(db.get_ipam_host_locations()["192.0.2.10"], {"Synthetic site"})
        self.assertNotIn("192.0.2.22", db.get_ipam_host_locations())
        self.assertFalse(db.is_global_ipam_entry(hunt_duplicate))
        with self.assertRaises(ValueError):
            db.resolve_managed_device_credential({"ipam_entry_id": hunt_only})
        self.assertIsNone(db.create_managed_device("bad", "192.0.2.22", "test",
                                                   ipam_entry_id=hunt_only))
        device_id = db.create_managed_device("good", "192.0.2.10", "test", ipam_entry_id=1)
        self.assertTrue(device_id)
        self.assertFalse(db.update_managed_device(device_id, ipam_entry_id=hunt_only))
        with self.assertRaises(ValueError):
            service.apply_parsed_device_config({"id": device_id, "ipam_entry_id": hunt_only}, {})
        with self.assertRaises(ValueError):
            db.upsert_interface_enriched(hunt_only, "eth0", global_only=True)
        with self.assertRaises(ValueError):
            db.upsert_physical_link(1, "eth0", hunt_only, "eth0", "config", global_only=True)
        with self.assertRaises(ValueError):
            db.create_ipam_config_snapshot(hunt_only, "pull", "synthetic", global_only=True)
        self.assertTrue(db.upsert_managed_device_arp(
            device_id, "192.0.2.22", "02:00:00:00:00:22", "eth0", 1))
        suggestion = db.upsert_device_subnet_suggestion(
            device_id, "192.0.2.22", "arp", observing_entry_id=1)
        with self.root.cursor() as cur:
            cur.execute("SELECT ipam_entry_id FROM ipam_device_arp_entries")
            self.assertIsNone(cur.fetchone()[0])
            cur.execute("""SELECT suggested_subnet_id, alternative_subnets
                           FROM ipam_device_subnet_suggestions WHERE id=%s""", (suggestion,))
            self.assertEqual(cur.fetchone(), (global_subnet, []))

    def test_passive_dhcp_updates_ignore_hunt_inventory(self):
        db = self.prepare_inventory()
        migrations = Path(__file__).resolve().parents[1] / "migrations"
        with self.root.cursor() as cur:
            cur.execute("""ALTER TABLE ipam_entries DROP COLUMN first_observed_at,
                DROP COLUMN last_observed_at;
                ALTER TABLE audit_log ADD target_name text;
                CREATE TABLE external_data_sources (id integer PRIMARY KEY,
                    source_type text DEFAULT 'elasticsearch');
                INSERT INTO external_data_sources(id) VALUES (1);
                CREATE TABLE ipam_locations (id serial PRIMARY KEY, name text UNIQUE);
                INSERT INTO ipam_locations(name) VALUES ('Site');
                CREATE TABLE ipam_discoveries (id serial PRIMARY KEY, ip_address text,
                    data_source_id int, status text, suggested_fields jsonb DEFAULT '{}',
                    updated_at timestamp DEFAULT now());""")
            for name in ("0011_ipam_discovery_location_mappings.sql",
                         "0012_ipam_discovery_mapping_lock.sql", "0015_ipam_dhcp_review.sql",
                         "0018_ipam_asset_freshness.sql", "0019_ipam_identity_history.sql",
                         "0020_ipam_dhcp_review_identity.sql"):
                cur.execute((migrations / name).read_text(encoding="utf-8"))
            cur.execute("""INSERT INTO ipam_discovery_location_mappings
                (data_source_id, subnet, network_location) VALUES (1,'198.51.100.0/24','Site')""")
        self.migrate()
        with self.root.cursor() as cur:
            cur.execute("""INSERT INTO ipam_entries(network, network_location, origin_mission_id)
                VALUES ('198.51.100.5','Site',1), ('198.51.100.6','Site',1)
                RETURNING id""")
            hunt_duplicate, hunt_only = [row[0] for row in cur.fetchall()]
            cur.execute("""INSERT INTO ipam_entries(network,network_location)
                VALUES ('198.51.100.5','Site') RETURNING id""")
            global_id = cur.fetchone()[0]
        lease = {"ip": "198.51.100.5", "data_source_id": 1, "source": "synthetic",
                 "mac": "02:00:00:00:00:01", "hostname": "global-host",
                 "observed_at": "2026-01-01T00:00:00Z",
                 "ip_evidence_field": "zeek.dhcp.address.assigned",
                 "mac_evidence_field": "zeek.dhcp.address.mac",
                 "dhcp_message_evidence": {"zeek.dhcp.msg_types": ["REQUEST", "ACK"]}}
        applied = db.apply_dhcp_lease_bindings([lease])
        self.assertEqual(applied["observations"][0]["ipam_entry_id"], global_id)
        hunt_result = db.apply_dhcp_lease_bindings([{**lease, "ip": "198.51.100.6"}])
        self.assertEqual(hunt_result["review_counts"], {"no_inventory_match": 1})
        review_id = hunt_result["observations"][0]["review_id"]
        app = FastAPI()
        app.include_router(build_dhcp_review_router(
            db, lambda: SimpleNamespace(analyst_id=10, analyst_name="Analyst", email="a@example.invalid")))
        with TestClient(app) as client:
            current = client.get(f"/api/admin/ipam/dhcp-reviews/{review_id}")
            self.assertEqual(current.status_code, 200)
            self.assertEqual(current.json()["current"]["entries"], [])
            decision = client.post(f"/api/admin/ipam/dhcp-reviews/{review_id}/decision", json={
                "action": "apply", "version": 1, "note": "synthetic",
                "entry_id": hunt_only, "network_location": "Site",
                "expected_mac": None, "expected_hostname": None, "fields": ["mac_address"]})
            self.assertEqual(decision.status_code, 409)
        observed = db.record_ipam_passive_observation({
            "ip": "198.51.100.5", "data_source_id": 1, "network_location": "Site",
            "mac_address": "02:00:00:00:00:01", "observed_at": "2026-01-02T00:00:00Z",
            "provenance": "elasticsearch_event"})
        self.assertTrue(observed["updated"])
        with self.root.cursor() as cur:
            cur.execute("""SELECT id, mac_address, system_name, last_observed_at
                           FROM ipam_entries WHERE id = ANY(%s) ORDER BY id""",
                        ([hunt_duplicate, hunt_only],))
            self.assertTrue(all(row[1:] == (None, None, None) for row in cur.fetchall()))

    def prepare_scan_results(self):
        db = self.prepare_inventory()
        with self.root.cursor() as cur:
            cur.execute("""CREATE TABLE ipam_scan_results (
                id serial PRIMARY KEY, job_id integer, ipam_entry_id integer REFERENCES ipam_entries,
                ip text, method text, result_json jsonb, raw_json jsonb, confidence double precision,
                evidence_json jsonb, review_status text, applied_at timestamp, reviewed_by text,
                captured_at timestamp DEFAULT now());
                CREATE TABLE ipam_scan_jobs (id integer PRIMARY KEY, profile_id integer, trigger_type text);
                INSERT INTO ipam_scan_jobs VALUES (1,NULL,'manual'),(2,NULL,'manual'),(3,NULL,'manual');
                CREATE TABLE ipam_device_candidates (
                    id serial PRIMARY KEY, host text UNIQUE NOT NULL, name text, device_type text,
                    platform_hint text, ipam_entry_id integer REFERENCES ipam_entries, confidence real DEFAULT 0,
                    source text NOT NULL, evidence jsonb DEFAULT '{}', last_seen timestamp,
                    updated_at timestamp, status text DEFAULT 'new');
                CREATE FUNCTION ipam_discovery_mapping_contains(address_text text, prefix cidr)
                RETURNS boolean AS $$
                BEGIN RETURN address_text::inet <<= prefix;
                EXCEPTION WHEN invalid_text_representation THEN RETURN false;
                END; $$ LANGUAGE plpgsql IMMUTABLE STRICT;
                ALTER TABLE ipam_entries ADD freshness_observation_floor_at timestamptz""")
        return db

    def test_global_scan_resolution_identity_and_legacy_mac_write(self):
        db = self.prepare_scan_results()
        service = IPAMAdvancedService(db)
        self.assertEqual(service._resolve_scan_targets(
            {"scope_type": "device", "scope_json": {"ipam_entry_id": 1}})[0]["ipam_entry_id"], 1)
        self.assertTrue(db.update_ipam_mac_address("192.0.2.10", "02:00:00:00:00:02"))
        self.migrate()
        with self.root.cursor() as cur:
            cur.execute("""INSERT INTO ipam_entries
                (network, network_location, system_name, origin_mission_id, do_not_scan)
                VALUES ('192.0.2.10', 'Synthetic site', 'hunt', 1, false),
                       ('192.0.2.12', 'Synthetic site', 'protected hunt', 1, true),
                       ('192.0.2.13', 'Synthetic site', 'hunt only', 1, false)
                RETURNING id""")
            duplicate, protected, hunt_only = [row[0] for row in cur.fetchall()]
        self.assertIsNone(db.get_ipam_entry(hunt_only, global_only=True))
        self.assertEqual(service._resolve_scan_targets(
            {"scope_type": "device", "scope_json": {"ipam_entry_id": hunt_only}}), [])
        targets = service._resolve_scan_targets(
            {"scope_type": "subnet", "scope_json": {"subnet_cidr": "192.0.2.8/29"}})
        self.assertNotIn("192.0.2.12", [target["ip"] for target in targets])
        by_ip = {target["ip"]: target["ipam_entry_id"] for target in targets}
        self.assertEqual(by_ip["192.0.2.10"], 1)
        self.assertIsNone(by_ip["192.0.2.13"])
        self.assertTrue(db.update_ipam_mac_address("192.0.2.10", "02:00:00:00:00:01"))
        self.assertFalse(db.update_ipam_mac_address("192.0.2.13", "02:00:00:00:00:01"))
        self.assertFalse(db.record_scan_telemetry(hunt_only, [443], {"source": "synthetic"}))
        self.assertIsNone(db.upsert_ipam_device_candidate(
            "192.0.2.13", "Switch", "active_scan", ipam_entry_id=hunt_only))
        self.assertIsNone(db.upsert_ipam_device_candidate(
            "192.0.2.14", "Switch", "topology_neighbor", observing_entry_id=hunt_only))
        candidate = db.upsert_ipam_device_candidate("192.0.2.10", "Switch", "active_scan", ipam_entry_id=1)
        self.assertIsNotNone(candidate)
        with self.root.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SELECT * FROM ipam_entries WHERE id=1")
            global_snapshot = scan_inventory_snapshot(dict(cur.fetchone()))
        observation = {"source": "netbios_nbstat", "trust": "unauthenticated_corroborative",
                       "mac_address": "02:00:00:00:00:01", "observed_at": "2025-01-01T00:00:00Z"}
        global_payload = {"identity_candidate": {"os": "Linux"}, "inventory_snapshot": global_snapshot,
                          "mac_observation": observation}
        global_result, review = db.create_auto_applied_scan_result(
            1, "netbios", 1, "192.0.2.10", global_payload,
            {"netbios": {"mac_observation": observation}}, .9, {})
        self.assertEqual(review, "pending_review")
        self.assertEqual(db.get_scan_result(global_result)["id"], global_result)
        self.assertIn(global_result, [row["id"] for row in db.get_scan_results(1)])
        self.assertIn(global_result, [row["id"] for row in db.get_scan_results_all()])
        with self.root.cursor() as cur:
            cur.execute("SELECT os,last_observed_at FROM ipam_entries WHERE id=1")
            self.assertEqual(cur.fetchone(), (None, None))
        with self.root.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SELECT * FROM ipam_entries WHERE id=%s", (hunt_only,))
            snapshot = scan_inventory_snapshot(dict(cur.fetchone()))
        payload = {"identity_candidate": {"system_name": "changed"}, "inventory_snapshot": snapshot}
        with self.assertRaises(ValueError):
            db.create_auto_applied_scan_result(1, "dns", hunt_only, "192.0.2.13", payload, {}, .9, {})
        self.assertIsNone(db.create_scan_result(1, "dns", payload, {}, hunt_only, "192.0.2.13"))
        with self.root.cursor() as cur:
            cur.execute("""INSERT INTO ipam_scan_results(job_id,ipam_entry_id,ip,method,result_json,review_status)
                VALUES (1,%s,'192.0.2.13','dns',%s,'pending_review') RETURNING id""",
                (hunt_only, Json(payload)))
            result_id = cur.fetchone()[0]
        self.assertIsNone(db.get_scan_result(result_id))
        self.assertNotIn(result_id, [row["id"] for row in db.get_scan_results(1)])
        self.assertNotIn(result_id, [row["id"] for row in db.get_scan_results_all()])
        with self.assertRaises(ScanReviewStateError):
            db.approve_scan_result_identity(result_id, "Analyst")
        with self.root.cursor() as cur:
            cur.execute("""SELECT id, mac_address, system_name, last_active_scan_at
                           FROM ipam_entries WHERE id=ANY(%s) ORDER BY id""", ([duplicate, hunt_only],))
            self.assertEqual([(row[1], row[3]) for row in cur.fetchall()], [(None, None), (None, None)])

    def test_global_scan_promotion_is_atomic_and_scope_safe(self):
        db = self.prepare_scan_results()
        with self.root.cursor() as cur:
            cur.execute("""INSERT INTO ipam_scan_results(job_id,ip,method,result_json,confidence,review_status)
                VALUES (1,'192.0.2.10','dns','{"identity_candidate":{"os":"Linux"}}',0.9,'unregistered_host')
                RETURNING id""")
            legacy = cur.fetchone()[0]
        self.assertEqual(db.promote_scan_result_global(legacy, "Synthetic site", reviewed_by="Analyst"), 1)
        self.migrate()
        with self.root.cursor() as cur:
            cur.execute("""INSERT INTO ipam_entries(network,network_location,system_name,origin_mission_id)
                VALUES ('198.51.100.10','Site','hunt-original',1) RETURNING id""")
            hunt = cur.fetchone()[0]
            cur.execute("""INSERT INTO ipam_scan_results(job_id,ip,method,result_json,confidence,review_status)
                VALUES (2,'198.51.100.10','dns',
                  '{"identity_candidate":{"system_name":"global-found"},"open_ports":[443]}',0.9,'unregistered_host'),
                       (3,'198.51.100.11','dns','{}',0.5,'unregistered_host')
                RETURNING id""")
            promoted, failing = [row[0] for row in cur.fetchall()]
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: db.promote_scan_result_global(promoted, "Site",
                                                                              reviewed_by="Analyst"), range(2)))
        self.assertEqual(sum(value is not None for value in outcomes), 1)
        global_id = next(value for value in outcomes if value is not None)
        self.assertNotEqual(global_id, hunt)
        with self.root.cursor() as cur:
            cur.execute("SELECT system_name,origin_mission_id FROM ipam_entries WHERE id=%s", (hunt,))
            self.assertEqual(cur.fetchone(), ("hunt-original", 1))
            cur.execute("""SELECT system_name,origin_mission_id,entry_origin,discovered_open_ports
                           FROM ipam_entries WHERE id=%s""", (global_id,))
            self.assertEqual(cur.fetchone(), ("global-found", None, "active_scan", [443]))
            cur.execute("""CREATE FUNCTION reject_promotion() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN RAISE EXCEPTION 'synthetic result failure'; END $$;
                CREATE TRIGGER reject_promotion BEFORE UPDATE ON ipam_scan_results
                FOR EACH ROW EXECUTE FUNCTION reject_promotion()""")
        with self.assertRaises(Exception):
            db.promote_scan_result_global(failing, "Site", reviewed_by="Analyst")
        with self.root.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM ipam_entries WHERE network='198.51.100.11'")
            self.assertEqual(cur.fetchone()[0], 0)
            cur.execute("SELECT ipam_entry_id,review_status FROM ipam_scan_results WHERE id=%s", (failing,))
            self.assertEqual(cur.fetchone(), (None, "unregistered_host"))

    def test_scan_write_rechecks_origin_after_concurrent_change(self):
        db = self.prepare_scan_results()
        self.migrate()
        with self.root.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SELECT * FROM ipam_entries WHERE id=1")
            snapshot = scan_inventory_snapshot(dict(cur.fetchone()))
            # Simulate a bad concurrent importer; normal migration 0032 forbids this.
            cur.execute("ALTER TABLE ipam_entries DISABLE TRIGGER check_ipam_entry_mission_origin")
        moving = self.connect()
        with moving.cursor() as cur:
            cur.execute("UPDATE ipam_entries SET origin_mission_id=1 WHERE id=1")
        started = threading.Event()
        def write_result():
            started.set()
            return db.create_auto_applied_scan_result(
                1, "dns", 1, "192.0.2.10",
                {"identity_candidate": {"os": "Linux"}, "inventory_snapshot": snapshot}, {}, .9, {})
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(write_result)
            try:
                self.assertTrue(started.wait(5))
                time.sleep(.2)
                self.assertFalse(future.done())
            finally:
                moving.commit()
            with self.assertRaises(ValueError):
                future.result(timeout=5)
        with self.root.cursor() as cur:
            cur.execute("SELECT os, origin_mission_id FROM ipam_entries WHERE id=1")
            self.assertEqual(cur.fetchone(), (None, 1))
            cur.execute("SELECT COUNT(*) FROM ipam_scan_results")
            self.assertEqual(cur.fetchone()[0], 0)

    def test_inventory_scope_methods_and_pending_schema(self):
        db = self.prepare_inventory()
        self.assertIsNone(db.get_ipam_entry_by_network("192.0.2.10", "Synthetic site")["origin_mission_id"])
        with self.assertRaises(HTTPException) as pending:
            db.get_all_ipam_entries(mission_id=1, analyst_id=10)
        self.assertEqual(pending.exception.status_code, 503)
        self.migrate()
        scoped_id = db.create_ipam_entry("192.0.2.10", "Synthetic site",
                                         origin_mission_id=1, actor={"id": 10})
        self.assertNotEqual(scoped_id, 1)
        self.assertEqual(db.get_ipam_entry_by_network("192.0.2.10", "Synthetic site")["id"], 1)
        self.assertEqual(db.get_ipam_entry_by_network("192.0.2.10", "Synthetic site",
                         mission_id=1, analyst_id=10)["id"], scoped_id)
        self.assertEqual(db.get_all_ipam_entries()["total"], 2)
        scoped = db.get_all_ipam_entries(mission_id=1, analyst_id=10)
        self.assertEqual(scoped["total"], 1)
        self.assertEqual(scoped["entries"][0]["origin_mission_id"], 1)
        self.assertIsNone(db.get_ipam_entry(1, mission_id=1, analyst_id=10))
        with self.assertRaises(HTTPException) as unauthorized:
            db.create_ipam_entry("192.0.2.11", "Synthetic site",
                                 origin_mission_id=1, actor={"id": 99})
        self.assertEqual(unauthorized.exception.status_code, 403)
        with self.assertRaises(HTTPException) as restricted:
            db.get_all_ipam_entries(mission_id=3, analyst_id=99)
        self.assertEqual(restricted.exception.status_code, 404)

    def test_global_subnet_expansion_before_and_after_migration(self):
        db = self.prepare_inventory()
        self.assertEqual(db.bulk_create_subnet_entries("192.0.2.0/30", "Site")["total"], 2)
        self.assertEqual(db.bulk_create_subnet_entries("192.0.2.0/30", "Site")["created"], 2)
        self.migrate()
        with self.root.cursor() as cur:
            cur.execute("""INSERT INTO ipam_entries(network, network_location, system_name, origin_mission_id)
                VALUES ('198.51.100.0/30','Site','hunt parent',1),
                       ('198.51.100.1','Site','hunt host',1)""")
        result = db.bulk_create_subnet_entries("198.51.100.0/30", "Site", system_name="global")
        self.assertEqual(result, {"created": 2, "skipped": 0, "total": 2})
        with self.root.cursor() as cur:
            cur.execute("""SELECT network, system_name, origin_mission_id FROM ipam_entries
                WHERE network LIKE '198.51.100.%' ORDER BY network, origin_mission_id NULLS FIRST""")
            self.assertEqual(cur.fetchall(), [
                ('198.51.100.0/30', 'global', None), ('198.51.100.0/30', 'hunt parent', 1),
                ('198.51.100.1', 'global', None), ('198.51.100.1', 'hunt host', 1),
                ('198.51.100.2', 'global', None)])
        self.assertEqual(db.bulk_create_subnet_entries("198.51.100.0/30", "Site")["total"], 2)

    def test_subnet_expansion_rolls_back_parent_and_hosts_on_insert_failure(self):
        db = self.prepare_inventory()
        self.migrate()
        with self.root.cursor() as cur:
            cur.execute("""INSERT INTO ipam_entries(network, network_location, origin_mission_id)
                           VALUES ('198.51.100.1','Site',1);
                ALTER TABLE ipam_entries ADD CONSTRAINT reject_global_host
                    CHECK (origin_mission_id IS NOT NULL OR network <> '198.51.100.2') NOT VALID""")
        with self.assertRaises(psycopg2.Error):
            db.bulk_create_subnet_entries("198.51.100.0/30", "Site")
        with self.root.cursor() as cur:
            cur.execute("""SELECT network, origin_mission_id FROM ipam_entries
                           WHERE network LIKE '198.51.100.%'""")
            self.assertEqual(cur.fetchall(), [('198.51.100.1', 1)])

    def test_subnet_expansion_rejects_partially_installed_scope_schema(self):
        db = self.prepare_inventory()
        with self.root.cursor() as cur:
            cur.execute("ALTER TABLE ipam_entries ADD origin_mission_id integer")
        with self.assertRaises(HTTPException) as unavailable:
            db.bulk_create_subnet_entries("198.51.100.0/30", "Site")
        self.assertEqual(unavailable.exception.status_code, 503)
        with self.root.cursor() as cur:
            cur.execute("SELECT count(*) FROM ipam_entries WHERE network_location='Site'")
            self.assertEqual(cur.fetchone()[0], 0)

    def test_global_import_modes_and_interface_parents_do_not_match_hunt_rows(self):
        db = self.prepare_inventory()
        self.migrate()
        with self.root.cursor() as cur:
            cur.execute("""INSERT INTO analyst_profiles VALUES (10,'actor@example.invalid','approved'),
                (20,'owner@example.invalid','approved');
                CREATE TABLE ipam_device_interfaces (parent_entry_id integer REFERENCES ipam_entries(id),
                    interface_name text, sub_interface text, ip_address text, subnet_mask text,
                    vlan integer, description text, admin_status text);
                INSERT INTO ipam_entries(network, network_location, system_name, origin_mission_id)
                VALUES ('203.0.113.1','Site','hunt only',1),
                       ('203.0.113.2','Site','hunt bulk',1) RETURNING id""")
            hunt, hunt_bulk = [r[0] for r in cur.fetchall()]
        row = {'network': '203.0.113.1', 'network_location': 'Site', 'system_name': 'global',
               'owner_analyst_email': 'owner@example.invalid'}
        actor = {'id': 10, 'name': 'Actor', 'email': 'actor@example.invalid'}
        result = db.bulk_upsert_ipam_entries([row], mode='update_only', actor=actor)
        self.assertEqual((result['updated'], result['skipped']), (0, 1))
        result = db.bulk_upsert_ipam_entries([row], mode='insert_only', actor=actor)
        self.assertEqual((result['created'], result['errored']), (1, 0))
        result = db.bulk_upsert_ipam_entries([{**row, 'system_name': 'changed'}], mode='upsert', actor=actor)
        self.assertEqual((result['updated'], result['errored']), (1, 0))
        self.assertEqual(db.bulk_create_ipam_entries([{'network': '203.0.113.2',
                         'network_location': 'Site', 'system_name': 'legacy global'}]), (1, 1))
        with self.root.cursor() as cur:
            cur.execute("""SELECT id, system_name, origin_mission_id FROM ipam_entries
                WHERE network='203.0.113.1' ORDER BY origin_mission_id NULLS FIRST""")
            global_entry, hunt_entry = cur.fetchall()
            self.assertEqual(global_entry[1:], ('changed', None))
            self.assertEqual(hunt_entry, (hunt, 'hunt only', 1))
            cur.execute("SELECT system_name FROM ipam_entries WHERE id=%s", (hunt_bulk,))
            self.assertEqual(cur.fetchone()[0], 'hunt bulk')
            cur.execute("SELECT actor_id, details->>'new_owner_analyst_id' FROM audit_log")
            self.assertEqual(cur.fetchall(), [(10, '20')])
        self.assertEqual(db.bulk_create_device_interfaces([
            {'parent_entry_id': hunt, 'interface_name': 'hunt-blocked'},
            {'parent_entry_id': global_entry[0], 'interface_name': 'global-ok'}]), 1)
        with self.root.cursor() as cur:
            cur.execute("SELECT parent_entry_id, interface_name FROM ipam_device_interfaces")
            self.assertEqual(cur.fetchall(), [(global_entry[0], 'global-ok')])

    def test_global_upsert_rechecks_origin_after_snapshot_race(self):
        db = self.prepare_inventory()
        self.migrate()
        with self.root.cursor() as cur:
            cur.execute("""INSERT INTO ipam_entries(network, network_location, system_name)
                           VALUES ('203.0.113.10','Site','global') RETURNING id""")
            entry_id = cur.fetchone()[0]
        snapshot, proceed = threading.Event(), threading.Event()
        class Cursor:
            def __init__(self, cursor):
                self.cursor, self.is_map = cursor, False
            def execute(self, query, *args):
                self.is_map = isinstance(query, str) and "SELECT id, network, network_location FROM ipam_entries" in query
                return self.cursor.execute(query, *args)
            def fetchall(self):
                rows = self.cursor.fetchall()
                if self.is_map:
                    snapshot.set()
                    if not proceed.wait(5):
                        raise TimeoutError("test synchronization failed")
                return rows
            def __getattr__(self, name):
                return getattr(self.cursor, name)
        class Connection:
            def __init__(self, conn):
                self.conn = conn
            def cursor(self, *args, **kwargs):
                return Cursor(self.conn.cursor(*args, **kwargs))
            def __getattr__(self, name):
                return getattr(self.conn, name)
        db.get_connection = lambda: Connection(self.connect())
        with ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(db.bulk_upsert_ipam_entries, [
                {'network': '203.0.113.10', 'network_location': 'Site', 'system_name': 'must not write'}],
                mode='upsert')
            try:
                self.assertTrue(snapshot.wait(5))
                with self.root.cursor() as cur:
                    cur.execute("DELETE FROM ipam_entries WHERE id=%s", (entry_id,))
                    cur.execute("""INSERT INTO ipam_entries(id, network, network_location, system_name, origin_mission_id)
                                   VALUES (%s, '203.0.113.10', 'Site', 'hunt replacement', 1)""", (entry_id,))
            finally:
                proceed.set()
            result = future.result(timeout=5)
        self.assertEqual((result['updated'], result['errored']), (0, 1))
        with self.root.cursor() as cur:
            cur.execute("SELECT system_name, origin_mission_id FROM ipam_entries WHERE id=%s", (entry_id,))
            self.assertEqual(cur.fetchone(), ('hunt replacement', 1))

    def _partial_xlsx_import_fixture(self):
        import openpyxl
        db = self.prepare_inventory()
        with self.root.cursor() as cur:
            cur.execute("""ALTER TABLE ipam_entries ADD origin_mission_id integer;
                CREATE TABLE ipam_device_interfaces (
                    parent_entry_id integer REFERENCES ipam_entries(id),
                    interface_name text CHECK (interface_name <> 'rejected'),
                    sub_interface text, ip_address text, subnet_mask text,
                    vlan integer, description text, admin_status text)""")
        db.log_ipam_import = lambda **kwargs: None
        source = (Path(__file__).resolve().parents[1] / 'main.py').read_text(encoding='utf-8')
        node = next(n for n in ast.parse(source).body
                    if isinstance(n, ast.AsyncFunctionDef) and n.name == 'import_ipam_excel')
        node.decorator_list = []
        module = ast.Module(body=[ast.ImportFrom(module='__future__', names=[
            ast.alias(name='annotations')], level=0), node], type_ignores=[])
        ast.fix_missing_locations(module)
        env = dict(vars(models))
        env.update(db=db, get_current_user=lambda _: SimpleNamespace(
            analyst_id=10, analyst_name='Actor', email='actor@example.invalid', is_admin=True),
            Cookie=Cookie, File=File, Form=Form, HTTPException=HTTPException,
            JSONResponse=JSONResponse, datetime=datetime, csv=csv, io=io, json=json, re=re,
            logger=logging.getLogger('ipam-import-partial-test'))
        exec(compile(module, 'ipam-import-partial-test', 'exec'), env)

        def run(network, names):
            book = openpyxl.Workbook()
            book.active.append(['Network', 'System Name'])
            book.active.append([network, 'synthetic'])
            sheet = book.create_sheet('Device Interfaces')
            sheet.append(['Parent Network', 'Interface Name', 'Sub-Interface'])
            for name in names:
                if name is None:
                    sheet.append([None, None, None])
                elif isinstance(name, tuple):
                    sheet.append([network, *name])
                else:
                    sheet.append([network, name])
            stream = io.BytesIO()
            book.save(stream)
            return asyncio.run(env['import_ipam_excel'](
                file=UploadFile(filename='synthetic.xlsx', file=io.BytesIO(stream.getvalue())),
                network_location='Site', dry_run=False, apply=True, mode='upsert', session_token='test'))
        return db, run

    def test_global_xlsx_interface_row_failure_is_explicit(self):
        db, run = self._partial_xlsx_import_fixture()
        result = run('203.0.113.11', [('rejected', '.100'), None, 'accepted'])
        self.assertEqual((result['created'], result['interfaces_imported'], result['interfaces_errored']), (1, 1, 1))
        self.assertEqual([row['parent_matched'] for row in result['interface_preview']], [False, True])
        self.assertIn('could not be imported', result['interface_preview'][0]['parent_error'])
        self.assertEqual([row['source_row'] for row in result['interface_preview']], [2, 4])
        self.assertEqual(result['interface_preview'][0]['sub_interface'], '.100')
        self.assertIn('1 interfaces errored', result['message'])
        with self.root.cursor() as cur:
            cur.execute("SELECT interface_name FROM ipam_device_interfaces")
            self.assertEqual(cur.fetchall(), [('accepted',)])

    def test_global_xlsx_interface_transaction_failures_disclose_entry_commit(self):
        db, run = self._partial_xlsx_import_fixture()
        original_upsert, original_connection = db.bulk_upsert_ipam_entries, db.get_connection

        class Cursor:
            def __init__(self, cursor):
                self.cursor, self.inserts = cursor, 0
            def __enter__(self):
                self.cursor.__enter__()
                return self
            def __exit__(self, *args):
                return self.cursor.__exit__(*args)
            def execute(self, query, *args):
                if query.startswith('INSERT INTO ipam_device_interfaces'):
                    self.inserts += 1
                    if self.inserts == 2:
                        raise RuntimeError('synthetic insert failure')
                if query.startswith('ROLLBACK TO SAVEPOINT'):
                    raise RuntimeError('synthetic savepoint failure')
                return self.cursor.execute(query, *args)
            def __getattr__(self, name):
                return getattr(self.cursor, name)

        class Connection:
            def __init__(self, conn, failure):
                self.conn, self.failure = conn, failure
            def cursor(self, *args, **kwargs):
                if self.failure == 'transaction':
                    raise RuntimeError('synthetic cursor failure')
                if self.failure == 'after_insert':
                    return Cursor(self.conn.cursor(*args, **kwargs))
                return self.conn.cursor(*args, **kwargs)
            def commit(self):
                if self.failure == 'commit_after':
                    self.conn.commit()
                raise RuntimeError('synthetic commit failure')
            def __getattr__(self, name):
                return getattr(self.conn, name)

        for index, failure in enumerate(('acquire', 'transaction', 'after_insert',
                                         'commit_before', 'commit_after'), 12):
            with self.subTest(failure=failure):
                db.get_connection = original_connection
                def upsert_then_fail(*args, **kwargs):
                    result = original_upsert(*args, **kwargs)
                    def connection():
                        if failure == 'acquire':
                            raise RuntimeError('synthetic connection failure')
                        return Connection(original_connection(), failure)
                    db.get_connection = connection
                    return result
                db.bulk_upsert_ipam_entries = upsert_then_fail
                response = run(f'203.0.113.{index}', ['eth0', 'eth1'] if failure == 'after_insert' else ['eth0'])
                self.assertEqual(response.status_code, 500)
                result = json.loads(response.body)
                self.assertEqual((result['created'], result['updated'], result['success_count']), (1, 0, 1))
                self.assertEqual(result['entry_commit_status'], 'committed')
                self.assertIn('entry upserts committed', result['detail'])
                uncertain = failure.startswith('commit_')
                self.assertEqual(result['interface_commit_status'], 'unknown' if uncertain else 'not_committed')
                self.assertEqual(result['interfaces_imported'], None if uncertain else 0)
                self.assertFalse(result['interface_preview'][0]['parent_matched'])
                self.assertTrue(result['interface_preview'][0]['parent_error'])
                with self.root.cursor() as cur:
                    cur.execute("SELECT id FROM ipam_entries WHERE network=%s", (f'203.0.113.{index}',))
                    entry_id = cur.fetchone()[0]
                    cur.execute("SELECT count(*) FROM ipam_device_interfaces WHERE parent_entry_id=%s", (entry_id,))
                    self.assertEqual(cur.fetchone()[0], int(failure == 'commit_after'))

    def test_global_xlsx_upsert_failure_does_not_claim_rollback(self):
        db, run = self._partial_xlsx_import_fixture()
        original_upsert = db.bulk_upsert_ipam_entries
        for index, commit in enumerate((False, True), 20):
            with self.subTest(commit=commit):
                def failing_upsert(*args, **kwargs):
                    if commit:
                        original_upsert(*args, **kwargs)
                    raise RuntimeError('synthetic upsert connection failure')
                db.bulk_upsert_ipam_entries = failing_upsert
                response = run(f'203.0.113.{index}', ['eth0'])
                self.assertEqual(response.status_code, 500)
                result = json.loads(response.body)
                self.assertEqual(result['entry_commit_status'], 'unknown')
                self.assertIsNone(result['created'])
                self.assertEqual(result['interface_commit_status'], 'not_attempted')
                self.assertIn('Inspect inventory before retrying', result['detail'])
                with self.root.cursor() as cur:
                    cur.execute("SELECT count(*) FROM ipam_entries WHERE network=%s", (f'203.0.113.{index}',))
                    self.assertEqual(cur.fetchone()[0], int(commit))
                    cur.execute("SELECT count(*) FROM ipam_device_interfaces")
                    self.assertEqual(cur.fetchone()[0], 0)

    def test_xlsx_import_preview_and_interface_resolution_are_global_only(self):
        import openpyxl
        db = self.prepare_inventory()
        self.migrate()
        with self.root.cursor() as cur:
            cur.execute("""CREATE TABLE ipam_device_interfaces (parent_entry_id integer REFERENCES ipam_entries(id),
                    interface_name text, sub_interface text, ip_address text, subnet_mask text,
                    vlan integer, description text, admin_status text);
                INSERT INTO ipam_entries(network, network_location, system_name, origin_mission_id)
                VALUES ('203.0.113.1','Site','hunt preview',1),
                       ('203.0.113.2','Site','hunt interface',1),
                       ('203.0.113.3','Site','global',NULL) RETURNING id""")
            _, hunt_interface, global_parent = [r[0] for r in cur.fetchall()]
        workbook = openpyxl.Workbook()
        sheet = workbook.active
        sheet.append(['Network', 'System Name'])
        sheet.append(['203.0.113.1', 'incoming'])
        sheet.append(['203.0.113.3', 'incoming'])
        iface = workbook.create_sheet('Device Interfaces')
        iface.append(['Parent Network', 'Interface Name'])
        iface.append(['203.0.113.2', 'blocked'])
        iface.append(['203.0.113.3', 'allowed'])
        stream = io.BytesIO()
        workbook.save(stream)
        content = stream.getvalue()
        source = (Path(__file__).resolve().parents[1] / 'main.py').read_text(encoding='utf-8')
        node = next(n for n in ast.parse(source).body
                    if isinstance(n, ast.AsyncFunctionDef) and n.name == 'import_ipam_excel')
        node.decorator_list = []
        module = ast.Module(body=[ast.ImportFrom(module='__future__', names=[
            ast.alias(name='annotations')], level=0), node], type_ignores=[])
        ast.fix_missing_locations(module)
        db.log_ipam_import = lambda **kwargs: None
        env = dict(vars(models))
        env.update(db=db, get_current_user=lambda _: SimpleNamespace(
            analyst_id=10, analyst_name='Actor', email='actor@example.invalid', is_admin=True),
            Cookie=Cookie, File=File, Form=Form, HTTPException=HTTPException,
            JSONResponse=JSONResponse, datetime=datetime, csv=csv, io=io, json=json, re=re,
            logger=logging.getLogger('ipam-import-test'))
        exec(compile(module, 'ipam-import-test', 'exec'), env)
        async def exercise():
            upload = lambda: UploadFile(filename='synthetic.xlsx', file=io.BytesIO(content))
            csv_data = b'Network,Entry ID,Origin Mission ID\n203.0.113.9,123,1\n'
            with self.assertRaises(HTTPException) as blocked:
                await env['import_ipam_excel'](file=UploadFile(filename='scoped.csv', file=io.BytesIO(csv_data)),
                    network_location='Site', dry_run=False, apply=True, mode='upsert', session_token='test')
            self.assertEqual(blocked.exception.status_code, 400)
            scoped_book = openpyxl.Workbook()
            scoped_book.active.append(['Network', 'Origin Mission ID'])
            scoped_book.active.append(['203.0.113.9', 1])
            scoped_stream = io.BytesIO()
            scoped_book.save(scoped_stream)
            with self.assertRaises(HTTPException) as blocked:
                await env['import_ipam_excel'](
                    file=UploadFile(filename='scoped.xlsx', file=io.BytesIO(scoped_stream.getvalue())),
                    network_location='Site', dry_run=False, apply=True, mode='upsert', session_token='test')
            self.assertEqual(blocked.exception.status_code, 400)
            interface_book = openpyxl.Workbook()
            interface_book.active.append(['Network', 'Origin Mission ID'])
            interface_book.active.append(['203.0.113.9', None])
            interface_sheet = interface_book.create_sheet('Device Interfaces')
            interface_sheet.append(['Parent Network/IP', 'Interface Name', 'Origin Mission ID'])
            interface_sheet.append(['203.0.113.3', 'must-not-attach', 1])
            interface_stream = io.BytesIO()
            interface_book.save(interface_stream)
            with self.assertRaises(HTTPException) as blocked:
                await env['import_ipam_excel'](
                    file=UploadFile(filename='interface.xlsx', file=io.BytesIO(interface_stream.getvalue())),
                    network_location='Site', dry_run=False, apply=True, mode='upsert', session_token='test')
            self.assertEqual(blocked.exception.status_code, 400)
            preview = await env['import_ipam_excel'](file=upload(), network_location='Site',
                dry_run=True, apply=False, mode='update_only', session_token='test')
            self.assertEqual(preview['duplicates_found'], 1)
            self.assertEqual([item['parent_matched'] for item in preview['interface_preview']], [False, True])
            applied = await env['import_ipam_excel'](file=upload(), network_location='Site',
                dry_run=False, apply=True, mode='update_only', session_token='test')
            self.assertEqual((applied['updated'], applied['skipped'], applied['interfaces_imported']), (1, 1, 1))
            self.assertEqual([item['parent_matched'] for item in applied['interface_preview']], [False, True])
        asyncio.run(exercise())
        with self.root.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM ipam_entries WHERE network='203.0.113.9'")
            self.assertEqual(cur.fetchone()[0], 0)
            cur.execute('SELECT parent_entry_id, interface_name FROM ipam_device_interfaces')
            self.assertEqual(cur.fetchall(), [(global_parent, 'allowed')])
            cur.execute('SELECT system_name FROM ipam_entries WHERE id=%s', (hunt_interface,))
            self.assertEqual(cur.fetchone()[0], 'hunt interface')

    def test_global_xlsx_interface_parent_resolution_requires_unambiguous_identity(self):
        import openpyxl
        db = self.prepare_inventory()
        with self.root.cursor() as cur:
            cur.execute("""ALTER TABLE ipam_entries ADD origin_mission_id integer;
                CREATE TABLE ipam_device_interfaces (parent_entry_id integer REFERENCES ipam_entries(id),
                    interface_name text, sub_interface text, ip_address text, subnet_mask text,
                    vlan integer, description text, admin_status text);
                INSERT INTO ipam_entries(network, network_location, origin_mission_id)
                VALUES ('203.0.113.1','A',NULL), ('203.0.113.1','B',NULL),
                       ('203.0.113.2','B',NULL), ('203.0.113.3','B',1)
                RETURNING id""")
            parent_a, parent_b, unique_parent, workspace_parent = [row[0] for row in cur.fetchall()]
        book = openpyxl.Workbook()
        book.active.append(['Network', 'Network Location', 'Entry ID', 'Origin Mission ID'])
        book.active.append(['203.0.113.1', 'A', parent_a, None])
        book.active.append(['203.0.113.1', 'B', parent_b, None])
        sheet = book.create_sheet('Device Interfaces')
        sheet.append(['Parent Network/IP', 'Interface Name', 'Entry ID'])
        sheet.append(['203.0.113.1', 'ambiguous', None])
        sheet.append(['203.0.113.1', 'valid-id', parent_a])
        sheet.append(['203.0.113.1', 'wrong-location', parent_b])
        sheet.append(['203.0.113.2', 'mismatched-id', parent_a])
        sheet.append(['203.0.113.1', 'invalid-id', 'not-an-id'])
        sheet.append(['203.0.113.3', 'workspace-only', None])
        sheet.append(['203.0.113.2', 'legacy-unambiguous', None])
        stream = io.BytesIO()
        book.save(stream)
        source = (Path(__file__).resolve().parents[1] / 'main.py').read_text(encoding='utf-8')
        node = next(n for n in ast.parse(source).body
                    if isinstance(n, ast.AsyncFunctionDef) and n.name == 'import_ipam_excel')
        node.decorator_list = []
        module = ast.Module(body=[ast.ImportFrom(module='__future__', names=[
            ast.alias(name='annotations')], level=0), node], type_ignores=[])
        ast.fix_missing_locations(module)
        db.log_ipam_import = lambda **kwargs: None
        env = dict(vars(models))
        env.update(db=db, get_current_user=lambda _: SimpleNamespace(
            analyst_id=10, analyst_name='Actor', email='actor@example.invalid', is_admin=True),
            Cookie=Cookie, File=File, Form=Form, HTTPException=HTTPException,
            JSONResponse=JSONResponse, datetime=datetime, csv=csv, io=io, json=json, re=re,
            logger=logging.getLogger('ipam-import-parent-test'))
        exec(compile(module, 'ipam-import-parent-test', 'exec'), env)

        async def run_import(content, apply, mode='insert_only'):
            return await env['import_ipam_excel'](
                file=UploadFile(filename='synthetic.xlsx', file=io.BytesIO(content)),
                network_location='A', dry_run=not apply, apply=apply, mode=mode, session_token='test')

        preview = asyncio.run(run_import(stream.getvalue(), False))
        applied = asyncio.run(run_import(stream.getvalue(), True))
        expected = [False, True, False, False, False, False, True]
        self.assertEqual([row['parent_matched'] for row in preview['interface_preview']], expected)
        self.assertEqual([row['parent_matched'] for row in applied['interface_preview']], expected)
        self.assertEqual(applied['interfaces_imported'], 2)
        self.assertIn('ambiguous', applied['interface_preview'][0]['parent_error'].lower())
        with self.root.cursor() as cur:
            cur.execute('SELECT parent_entry_id, interface_name FROM ipam_device_interfaces ORDER BY interface_name')
            self.assertEqual(cur.fetchall(), [(unique_parent, 'legacy-unambiguous'), (parent_a, 'valid-id')])
            cur.execute('SELECT COUNT(*) FROM ipam_device_interfaces WHERE parent_entry_id IN (%s, %s)',
                        (parent_b, workspace_parent))
            self.assertEqual(cur.fetchone()[0], 0)

        duplicate = openpyxl.Workbook()
        duplicate.active.append(['Network', 'Network Location', 'Entry ID'])
        duplicate.active.append(['203.0.113.1', 'A', parent_a])
        duplicate.active.append(['203.0.113.1', 'A', parent_a])
        dup_sheet = duplicate.create_sheet('Device Interfaces')
        dup_sheet.append(['Parent Network/IP', 'Interface Name', 'Entry ID'])
        dup_sheet.append(['203.0.113.1', 'duplicate-source-id', parent_a])
        dup_stream = io.BytesIO()
        duplicate.save(dup_stream)
        result = asyncio.run(run_import(dup_stream.getvalue(), True))
        self.assertEqual(result['interfaces_imported'], 0)
        self.assertFalse(result['interface_preview'][0]['parent_matched'])

        wrong_site = openpyxl.Workbook()
        wrong_site.active.append(['Network', 'Network Location'])
        wrong_site.active.append(['203.0.113.2', 'B'])
        wrong_sheet = wrong_site.create_sheet('Device Interfaces')
        wrong_sheet.append(['Parent Network/IP', 'Interface Name'])
        wrong_sheet.append(['203.0.113.2', 'wrong-site'])
        wrong_stream = io.BytesIO()
        wrong_site.save(wrong_stream)
        for apply in (False, True):
            result = asyncio.run(run_import(wrong_stream.getvalue(), apply, mode='update_only'))
            self.assertFalse(result['interface_preview'][0]['parent_matched'])

        race = openpyxl.Workbook()
        race.active.append(['Network', 'Network Location', 'Entry ID'])
        race.active.append(['203.0.113.1', 'A', parent_a])
        race_sheet = race.create_sheet('Device Interfaces')
        race_sheet.append(['Parent Network/IP', 'Interface Name', 'Entry ID'])
        race_sheet.append(['203.0.113.1', 'moved-parent', parent_a])
        race_stream = io.BytesIO()
        race.save(race_stream)
        entered = threading.Event()
        class Cursor:
            def __init__(self, cursor):
                self.cursor = cursor
            def __enter__(self):
                self.cursor.__enter__()
                return self
            def __exit__(self, *args):
                return self.cursor.__exit__(*args)
            def execute(self, query, *args):
                if isinstance(query, str) and query.startswith('LOCK TABLE ipam_entries'):
                    entered.set()
                return self.cursor.execute(query, *args)
            def __getattr__(self, name):
                return getattr(self.cursor, name)
        class Connection:
            def __init__(self, conn):
                self.conn = conn
            def cursor(self, *args, **kwargs):
                return Cursor(self.conn.cursor(*args, **kwargs))
            def __getattr__(self, name):
                return getattr(self.conn, name)
        writer = self.connect()
        try:
            with writer.cursor() as cur:
                cur.execute("UPDATE ipam_entries SET network='203.0.113.99' WHERE id=%s", (parent_a,))
            with patch.object(db, 'get_connection', side_effect=lambda: Connection(self.connect())):
                with ThreadPoolExecutor(max_workers=1) as pool:
                    future = pool.submit(asyncio.run, run_import(race_stream.getvalue(), True))
                    try:
                        self.assertTrue(entered.wait(5))
                    finally:
                        writer.commit()
                    result = future.result(timeout=5)
            self.assertEqual(result['interfaces_imported'], 0)
            self.assertFalse(result['interface_preview'][0]['parent_matched'])
            with self.root.cursor() as cur:
                cur.execute("SELECT COUNT(*) FROM ipam_device_interfaces WHERE interface_name='moved-parent'")
                self.assertEqual(cur.fetchone()[0], 0)
        finally:
            writer.close()

    def test_backup_duplicate_scope_and_restore_guard(self):
        self.migrate()
        manager = DatabaseManager({})
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute("""INSERT INTO ipam_entries (network, network_location, origin_mission_id)
                               VALUES ('192.0.2.10', 'Synthetic site', 1)""")
                cols = ["network", "network_location", "origin_mission_id"]
                vals = ["'192.0.2.10'", "'Synthetic site'", "NULL"]
                self.assertEqual(manager._check_merge_conflict("ipam_entries", cols, vals, cur), (True, 1))
                vals[2] = "1"
                with self.assertRaisesRegex(ValueError, "Cannot remap"):
                    manager._check_merge_conflict("ipam_entries", cols, vals, cur)
                self.assertEqual(manager._check_merge_conflict("ipam_entries", cols, vals, cur,
                                 id_maps={"missions": {1: 1}}), (True, 2))
                self.assertEqual(manager._check_merge_conflict("ipam_entries", cols, vals, cur,
                                 id_maps={"missions": {1: 2}}), (False, None))
                _validate_restored_ipam_origins(cur)
                cur.execute("SET LOCAL session_replication_role = 'replica'")
                cur.execute("""INSERT INTO ipam_entries (network, network_location, origin_mission_id)
                               VALUES ('192.0.2.99', 'Synthetic site', 999)""")
                with self.assertRaises(ValueError):
                    _validate_restored_ipam_origins(cur)
                conn.rollback()

    def test_scoped_mutations_enforce_origin_and_audit_atomicity(self):
        db = self.prepare_inventory()
        self.migrate()
        actor = {"id": 10, "name": "Synthetic actor", "email": "actor@example.invalid"}
        other = {"id": 99, "name": "Viewer"}
        scoped = db.create_ipam_entry("192.0.2.11", "Synthetic site", origin_mission_id=1, actor=actor)
        archived = None
        with self.root.cursor() as cur:
            cur.execute("""INSERT INTO ipam_entries(network, network_location, origin_mission_id)
                           VALUES ('192.0.2.12', 'Synthetic site', 4) RETURNING id""")
            archived = cur.fetchone()[0]
        for operation in (
            lambda: db.update_ipam_entry(scoped, system_name="wrong", actor=other),
            lambda: db.append_ipam_comment(scoped, {"text": "wrong"}, actor=other),
            lambda: db.delete_ipam_entry(scoped, actor=other),
            lambda: db.update_ipam_entry(scoped, system_name="wrong"),
        ):
            with self.assertRaises(HTTPException) as denied:
                operation()
            self.assertEqual(denied.exception.status_code, 403)
        self.assertFalse(db.update_ipam_entry(scoped, system_name="wrong", actor=actor, mission_id=2))
        self.assertFalse(db.append_ipam_comment(scoped, {"text": "wrong"}, actor=actor, mission_id=2))
        self.assertFalse(db.delete_ipam_entry(scoped, actor=actor, mission_id=2))
        with self.assertRaises(HTTPException) as archived_error:
            db.append_ipam_comment(archived, {"text": "wrong"}, actor=actor)
        self.assertEqual(archived_error.exception.status_code, 409)
        denied_bulk = fill_empty_ipam_entries(db, [SimpleNamespace(id=scoped, changes={"system_name": "wrong"})], other)
        self.assertEqual(len(denied_bulk["failed"]), 1)
        self.assertTrue(db.update_ipam_entry(scoped, system_name="new", analyst_name=actor["name"],
                                             actor=actor, mission_id=1, audit_action=True))
        self.assertTrue(db.append_ipam_comment(scoped, {"text": "approved"}, actor=actor))
        with self.root.cursor() as cur:
            cur.execute("SELECT system_name, comments FROM ipam_entries WHERE id=%s", (scoped,))
            name, comments = cur.fetchone()
            self.assertEqual(name, "new")
            self.assertEqual(comments[-1]["text"], "approved")
            cur.execute("SELECT action, actor_id FROM audit_log")
            self.assertEqual(cur.fetchall(), [("update_ipam_entry", 10)])
            cur.execute("ALTER TABLE audit_log ADD CONSTRAINT reject_audit CHECK (false) NOT VALID")
        with self.assertRaises(psycopg2.Error):
            db.delete_ipam_entry(scoped, actor=actor, audit_action=True)
        with self.root.cursor() as cur:
            cur.execute("SELECT count(*) FROM ipam_entries WHERE id=%s", (scoped,))
            self.assertEqual(cur.fetchone()[0], 1)
            cur.execute("ALTER TABLE audit_log DROP CONSTRAINT reject_audit")
        self.assertTrue(db.delete_ipam_entry(scoped, actor=actor, audit_action=True))
        self.assertTrue(db.update_ipam_entry(1, system_name="legacy", actor=other))

    def test_hunt_revocation_serializes_with_scoped_write(self):
        db = self.prepare_inventory()
        self.migrate()
        with self.root.cursor() as cur:
            cur.execute("""INSERT INTO hunt_operations VALUES (7, 10);
                INSERT INTO mission_hunts VALUES (1, 7, TRUE);
                DELETE FROM mission_members WHERE mission_id=1 AND analyst_id=11;
                INSERT INTO hunt_team_members VALUES (7, 11);
                INSERT INTO ipam_entries(network, network_location, origin_mission_id)
                    VALUES ('192.0.2.20', 'Synthetic site', 1) RETURNING id""")
            entry_id = cur.fetchone()[0]
        revoke = self.connect()
        started = threading.Event()
        with revoke.cursor() as cur:
            cur.execute("SELECT id FROM hunt_operations WHERE id=7 FOR UPDATE")
            cur.execute("DELETE FROM hunt_team_members WHERE hunt_id=7 AND analyst_id=11")
        def write():
            started.set()
            return db.append_ipam_comment(entry_id, {"text": "revoked"}, actor={"id": 11})
        with ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(write)
            try:
                self.assertTrue(started.wait(5))
                time.sleep(0.2)
                self.assertFalse(future.done())
            finally:
                revoke.commit()
            with self.assertRaises(HTTPException) as denied:
                future.result(timeout=5)
            self.assertEqual(denied.exception.status_code, 403)
        with self.root.cursor() as cur:
            cur.execute("SELECT comments FROM ipam_entries WHERE id=%s", (entry_id,))
            self.assertIsNone(cur.fetchone()[0])

    def test_scoped_mutation_routes_keep_admin_and_scope_checks(self):
        db = self.prepare_inventory()
        self.migrate()
        entry_id = db.create_ipam_entry("192.0.2.30", "Synthetic site", origin_mission_id=1,
                                        actor={"id": 10})
        source = (Path(__file__).resolve().parents[1] / "main.py").read_text(encoding="utf-8")
        selected = {"update_ipam_entry", "append_ipam_comment", "delete_ipam_entry"}
        nodes = [node for node in ast.parse(source).body
                 if isinstance(node, ast.AsyncFunctionDef) and node.name in selected]
        for node in nodes:
            node.decorator_list = []
        module = ast.Module(body=[ast.ImportFrom(module="__future__",
                            names=[ast.alias(name="annotations")], level=0)] + nodes, type_ignores=[])
        ast.fix_missing_locations(module)
        current = [SimpleNamespace(analyst_id=99, analyst_name="Viewer", email="viewer@example.invalid",
                                   is_admin=False)]
        env = {"db": db, "get_current_user": lambda token: current[0] if token else None,
               "Cookie": Cookie, "Query": Query, "HTTPException": HTTPException,
               "JSONResponse": JSONResponse, "logger": logging.getLogger("ipam-route-test"),
               "datetime": datetime, "NETWORK_DEVICE_TYPES": {"Router", "Switch", "Firewall"}}
        exec(compile(module, "ipam-route-test", "exec"), env)
        async def exercise():
            with self.assertRaises(HTTPException) as viewer:
                await env["update_ipam_entry"](entry_id, IPAMEntryUpdate(system_name="bad"),
                                               session_token="test", mission_id=None)
            self.assertEqual(viewer.exception.status_code, 403)
            current[0] = SimpleNamespace(analyst_id=10, analyst_name="Owner", email="owner@example.invalid",
                                         is_admin=False)
            with self.assertRaises(HTTPException) as mismatch:
                await env["append_ipam_comment"](entry_id, {"text": "bad"}, session_token="test", mission_id=2)
            self.assertEqual(mismatch.exception.status_code, 404)
            with self.assertRaises(HTTPException) as non_admin:
                await env["delete_ipam_entry"](entry_id, session_token="test", mission_id=1)
            self.assertEqual(non_admin.exception.status_code, 403)
            response = await env["update_ipam_entry"](entry_id, IPAMEntryUpdate(system_name="safe"),
                                                       session_token="test", mission_id=1)
            self.assertEqual(json.loads(response.body)["system_name"], "safe")
            current[0] = SimpleNamespace(analyst_id=99, analyst_name="Admin", email="admin@example.invalid",
                                         is_admin=True)
            with self.assertRaises(HTTPException) as admin_not_member:
                await env["delete_ipam_entry"](entry_id, session_token="test", mission_id=None)
            self.assertEqual(admin_not_member.exception.status_code, 403)
            current[0].analyst_id = 10
            self.assertEqual((await env["delete_ipam_entry"](
                entry_id, session_token="test", mission_id=1))["message"],
                "IPAM entry deleted successfully")
        asyncio.run(exercise())

    def test_location_update_authorizes_and_rolls_back_conflicts_and_audits(self):
        db = self.prepare_inventory()
        identity_migration = (Path(__file__).resolve().parents[1] /
                              'migrations/0019_ipam_identity_history.sql').read_text(encoding='utf-8')
        with self.root.cursor() as cur:
            cur.execute("ALTER TABLE audit_log ADD target_name text")
            cur.execute(identity_migration)
            cur.execute("""INSERT INTO ipam_entries(network,network_location,owner_analyst_id)
                VALUES ('192.0.2.10','Other site',55) RETURNING id""")
            legacy = cur.fetchone()[0]
        actor = {'id': 10, 'name': 'Actor', 'email': 'actor@example.invalid'}
        for invalid in (' ', 'x' * 201, 7):
            with self.assertRaises(ValueError):
                db.update_ipam_entry(legacy, network_location=invalid, actor=actor)
        with self.assertRaises(HTTPException) as legacy_conflict:
            db.update_ipam_entry(legacy, network_location='Synthetic site',
                                 actor=actor, analyst_name=actor['name'], audit_action='bulk_update_ipam')
        self.assertEqual(legacy_conflict.exception.status_code, 409)
        with self.root.cursor() as cur:
            cur.execute("SELECT network_location,comments FROM ipam_entries WHERE id=%s", (legacy,))
            self.assertEqual(cur.fetchone(), ('Other site', None))
            cur.execute("SELECT count(*) FROM audit_log")
            self.assertEqual(cur.fetchone()[0], 0)
        self.assertTrue(db.update_ipam_entry(legacy, network_location='  New site  ',
                                             actor=actor, analyst_name=actor['name'],
                                             audit_action='bulk_update_ipam'))
        with self.root.cursor() as cur:
            cur.execute("SELECT network_location,comments FROM ipam_entries WHERE id=%s", (legacy,))
            location, comments = cur.fetchone()
            self.assertEqual(location, 'New site')
            self.assertIn('Network Location: Other site', comments[0]['text'])
            self.assertEqual(comments[0]['analyst'], actor['name'])
            cur.execute("SELECT action,actor_id,details FROM audit_log ORDER BY id")
            identity, mutation = cur.fetchall()
            self.assertEqual((identity[0], identity[1]), ('ipam_identity_changed', 10))
            self.assertEqual(identity[2]['previous']['assigned_analyst_id'], 55)
            self.assertEqual(identity[2]['current']['network_location'], 'New site')
            self.assertEqual((mutation[0], mutation[1]), ('bulk_update_ipam', 10))
            self.assertEqual(mutation[2]['network_location'], {'before': 'Other site', 'after': 'New site'})
            cur.execute("""INSERT INTO ipam_entries(network,network_location,system_name)
                           VALUES ('192.0.2.99','New site','other') RETURNING id""")
            network_entry = cur.fetchone()[0]
            cur.execute("CREATE UNIQUE INDEX synthetic_system_name_unique ON ipam_entries(system_name)")
        with self.assertRaises(HTTPException) as network_conflict:
            db.update_ipam_entry(network_entry, network='192.0.2.10',
                                 actor=actor, analyst_name=actor['name'], audit_action='bulk_update_ipam')
        self.assertEqual(network_conflict.exception.status_code, 409)
        with self.assertRaises(psycopg2.errors.UniqueViolation):
            db.update_ipam_entry(network_entry, network='192.0.2.99', system_name='legacy',
                                 actor=actor, analyst_name=actor['name'], audit_action='bulk_update_ipam')

        self.migrate()
        with self.root.cursor() as cur:
            cur.execute("""INSERT INTO ipam_entries(network,network_location,origin_mission_id)
                VALUES ('192.0.2.10','Source site',1),('192.0.2.10','Collision site',1),
                       ('192.0.2.10','New site',2) RETURNING id""")
            one, _, _ = [row[0] for row in cur.fetchall()]
        with self.assertRaises(HTTPException):
            db.update_ipam_entry(one, network_location='Denied', actor={'id': 99})
        with self.assertRaises(HTTPException) as scoped_conflict:
            db.update_ipam_entry(one, network_location='Collision site',
                                 actor=actor, analyst_name=actor['name'], audit_action='bulk_update_ipam')
        self.assertEqual(scoped_conflict.exception.status_code, 409)
        # Matching Global/other-workspace identities do not collide after 0032.
        self.assertTrue(db.update_ipam_entry(one, network_location='New site',
                                             actor=actor, analyst_name=actor['name']))
        with self.root.cursor() as cur:
            cur.execute("SELECT network_location,origin_mission_id FROM ipam_entries WHERE id=%s", (one,))
            self.assertEqual(cur.fetchone(), ('New site', 1))
            cur.execute("""ALTER TABLE audit_log ADD CONSTRAINT reject_location_audit
                CHECK (action <> 'bulk_update_ipam') NOT VALID""")
            cur.execute("SELECT count(*) FROM audit_log")
            audit_count = cur.fetchone()[0]
        with self.assertRaises(psycopg2.Error):
            db.update_ipam_entry(one, network_location='Must roll back', actor=actor,
                                 analyst_name=actor['name'], audit_action='bulk_update_ipam')
        with self.root.cursor() as cur:
            cur.execute("SELECT network_location FROM ipam_entries WHERE id=%s", (one,))
            self.assertEqual(cur.fetchone()[0], 'New site')
            cur.execute("SELECT count(*) FROM audit_log")
            self.assertEqual(cur.fetchone()[0], audit_count)

    def test_bulk_coverage_uses_locked_device_type_after_concurrent_change(self):
        db = self.prepare_inventory()
        self.migrate()
        db.add_audit_log = lambda **kwargs: None
        with self.root.cursor() as cur:
            cur.execute("""INSERT INTO ipam_entries (network, network_location, origin_mission_id)
                           VALUES ('192.0.2.90', 'Synthetic site', 1) RETURNING id""")
            workspace_id = cur.fetchone()[0]
        source = (Path(__file__).resolve().parents[1] / "main.py").read_text(encoding="utf-8")
        endpoint = next(node for node in ast.parse(source).body
                        if isinstance(node, ast.AsyncFunctionDef) and node.name == "bulk_update_ipam_entries")
        endpoint.decorator_list = []
        module = ast.Module(body=[ast.ImportFrom(module="__future__", names=[
            ast.alias(name="annotations")], level=0), endpoint], type_ignores=[])
        ast.fix_missing_locations(module)
        env = dict(vars(models))
        env.update(db=db, Cookie=Cookie, HTTPException=HTTPException, fill_empty_ipam_entries=fill_empty_ipam_entries,
                   get_current_user=lambda _: SimpleNamespace(analyst_id=10, analyst_name="Actor",
                                                               email="actor@example.invalid"),
                   logger=logging.getLogger("bulk-coverage-test"))
        exec(compile(module, "bulk-coverage-test", "exec"), env)
        original_lock = database_module._lock_ipam_entry_for_write
        for entry_id, initial, concurrent, expected in (
                (1, "Server", "Router", (False, False, False)),
                (workspace_id, "Router", "Server", (True, True, True))):
            with self.subTest(entry_id=entry_id, concurrent=concurrent):
                with self.root.cursor() as cur:
                    cur.execute("""UPDATE ipam_entries SET device_type=%s, has_elastic=false,
                                   has_hx=false, has_sysmon=false, has_vuln_scan=true WHERE id=%s""",
                                (initial, entry_id))
                writer = self.connect()
                reached = threading.Event()

                def observe_lock(cursor, item_id, actor, mission_id=None):
                    reached.set()
                    return original_lock(cursor, item_id, actor, mission_id)

                try:
                    with writer.cursor() as cur:
                        cur.execute("UPDATE ipam_entries SET device_type=%s WHERE id=%s", (concurrent, entry_id))
                    request = models.IPAMBulkUpdateRequest(updates=[{
                        "id": entry_id,
                        "changes": {"has_elastic": True, "has_hx": True, "has_sysmon": True},
                    }])
                    with patch.object(database_module, "_lock_ipam_entry_for_write", observe_lock):
                        with ThreadPoolExecutor(max_workers=1) as pool:
                            future = pool.submit(asyncio.run, env["bulk_update_ipam_entries"](request, session_token="test"))
                            try:
                                self.assertTrue(reached.wait(5))
                            finally:
                                writer.commit()
                            self.assertEqual(future.result(timeout=5)["success"], [entry_id])
                finally:
                    writer.close()
                with self.root.cursor() as cur:
                    cur.execute("""SELECT device_type, has_elastic, has_hx, has_sysmon, has_vuln_scan
                                   FROM ipam_entries WHERE id=%s""", (entry_id,))
                    self.assertEqual(cur.fetchone(), (concurrent, *expected, True))

        for new_type, expected in (("switch", (False, False, False)), ("Server", (True, True, True))):
            with self.subTest(new_type=new_type):
                request = models.IPAMBulkUpdateRequest(updates=[{
                    "id": workspace_id,
                    "changes": {"device_type": new_type, "has_elastic": True, "has_hx": True, "has_sysmon": True},
                }])
                result = asyncio.run(env["bulk_update_ipam_entries"](request, session_token="test"))
                self.assertEqual(result["success"], [workspace_id])
                with self.root.cursor() as cur:
                    cur.execute("SELECT has_elastic, has_hx, has_sysmon FROM ipam_entries WHERE id=%s", (workspace_id,))
                    self.assertEqual(cur.fetchone(), expected)

        env["get_current_user"] = lambda _: SimpleNamespace(
            analyst_id=99, analyst_name="Viewer", email="viewer@example.invalid")
        denied = models.IPAMBulkUpdateRequest(updates=[{
            "id": workspace_id, "changes": {"has_elastic": False},
        }])
        result = asyncio.run(env["bulk_update_ipam_entries"](denied, session_token="test"))
        self.assertEqual(result["success"], [])
        self.assertEqual([item["id"] for item in result["failed"]], [workspace_id])
        with self.root.cursor() as cur:
            cur.execute("SELECT has_elastic FROM ipam_entries WHERE id=%s", (workspace_id,))
            self.assertTrue(cur.fetchone()[0])
            cur.execute("SELECT COUNT(*) FROM audit_log WHERE action='bulk_update_ipam'")
            self.assertEqual(cur.fetchone()[0], 4)

    def test_individual_coverage_uses_locked_device_type_after_concurrent_change(self):
        db = self.prepare_inventory()
        self.migrate()
        source = (Path(__file__).resolve().parents[1] / "main.py").read_text(encoding="utf-8")
        endpoint = next(node for node in ast.parse(source).body
                        if isinstance(node, ast.AsyncFunctionDef) and node.name == "update_ipam_entry")
        endpoint.decorator_list = []
        module = ast.Module(body=[ast.ImportFrom(module="__future__", names=[
            ast.alias(name="annotations")], level=0), endpoint], type_ignores=[])
        ast.fix_missing_locations(module)
        env = dict(vars(models))
        env.update(db=db, Cookie=Cookie, Query=Query, HTTPException=HTTPException,
                   JSONResponse=JSONResponse, datetime=datetime,
                   get_current_user=lambda _: SimpleNamespace(analyst_id=10, analyst_name="Actor",
                                                               email="actor@example.invalid"),
                   logger=logging.getLogger("individual-coverage-test"))
        exec(compile(module, "individual-coverage-test", "exec"), env)
        original_lock = database_module._lock_ipam_entry_for_write
        for initial, concurrent, expected in (
                ("Server", "Router", (False, False, False)),
                ("Router", "Server", (True, True, True))):
            with self.subTest(initial=initial, concurrent=concurrent):
                with self.root.cursor() as cur:
                    cur.execute("""UPDATE ipam_entries SET device_type=%s, has_elastic=false,
                                   has_hx=false, has_sysmon=false WHERE id=1""", (initial,))
                writer = self.connect()
                reached = threading.Event()

                def observe_lock(cursor, item_id, actor, mission_id=None):
                    reached.set()
                    return original_lock(cursor, item_id, actor, mission_id)

                try:
                    with writer.cursor() as cur:
                        cur.execute("UPDATE ipam_entries SET device_type=%s WHERE id=1", (concurrent,))
                    entry = models.IPAMEntryUpdate(has_elastic=True, has_hx=True, has_sysmon=True)
                    with patch.object(database_module, "_lock_ipam_entry_for_write", observe_lock):
                        with ThreadPoolExecutor(max_workers=1) as pool:
                            future = pool.submit(asyncio.run, env["update_ipam_entry"](
                                1, entry, session_token="test", mission_id=None))
                            try:
                                self.assertTrue(reached.wait(5))
                            finally:
                                writer.commit()
                            self.assertEqual(future.result(timeout=5).status_code, 200)
                finally:
                    writer.close()
                with self.root.cursor() as cur:
                    cur.execute("SELECT device_type, has_elastic, has_hx, has_sysmon FROM ipam_entries WHERE id=1")
                    self.assertEqual(cur.fetchone(), (concurrent, *expected))

    def test_bulk_fill_empty_authorizes_and_audits_each_committed_entry(self):
        db = self.prepare_inventory()
        self.migrate()
        actor = {"id": 10, "name": "Actor", "email": "actor@example.invalid"}
        with self.root.cursor() as cur:
            cur.execute("""INSERT INTO ipam_entries(network,network_location,origin_mission_id)
                VALUES ('198.51.100.10','Site',1), ('198.51.100.11','Site',2)
                RETURNING id""")
            one, two = [row[0] for row in cur.fetchall()]
        updates = [SimpleNamespace(id=one, changes={'system_name': 'allowed'}),
                   SimpleNamespace(id=two, changes={'system_name': 'denied'})]
        result = fill_empty_ipam_entries(db, updates, actor, audit_action=True)
        self.assertEqual(result['success'], [one])
        self.assertEqual([item['id'] for item in result['failed']], [two])
        with self.root.cursor() as cur:
            cur.execute("SELECT system_name FROM ipam_entries WHERE id=%s", (two,))
            self.assertIsNone(cur.fetchone()[0])
            cur.execute("SELECT action, details->>'entry_id' FROM audit_log")
            self.assertEqual(cur.fetchall(), [('bulk_update_ipam', str(one))])
            cur.execute("ALTER TABLE audit_log ADD CONSTRAINT reject_audit CHECK (false) NOT VALID")
        failed = fill_empty_ipam_entries(db, [SimpleNamespace(
            id=one, changes={'description': 'must roll back'})], actor, audit_action=True)
        self.assertEqual(failed['success'], [])
        self.assertEqual(failed['failed'][0]['id'], one)
        with self.assertRaises(psycopg2.Error):
            db.update_ipam_entry(one, system_name='must roll back', actor=actor,
                                 analyst_name=actor['name'], audit_action='bulk_update_ipam')
        with self.root.cursor() as cur:
            cur.execute("SELECT system_name, description FROM ipam_entries WHERE id=%s", (one,))
            self.assertEqual(cur.fetchone(), ('allowed', None))

    def test_scoped_clear_and_bulk_delete_are_atomic(self):
        db = self.prepare_inventory()
        self.migrate()
        actor = {"id": 10, "name": "Actor", "email": "actor@example.invalid"}
        viewer = {"id": 99, "name": "Viewer"}
        with self.root.cursor() as cur:
            cur.execute("""INSERT INTO ipam_entries (network, network_location, system_name, origin_mission_id)
                VALUES ('192.0.2.21','Synthetic site','one',1),
                       ('192.0.2.22','Synthetic site','two',2) RETURNING id""")
            one, two = [row[0] for row in cur.fetchall()]
        with self.assertRaises(HTTPException):
            clear_ipam_field(db, one, "system_name", "one", viewer)
        self.assertFalse(clear_ipam_field(db, one, "system_name", "one", actor, mission_id=2))
        with self.assertRaises(StaleIPAMFieldError):
            clear_ipam_field(db, one, "system_name", "old", actor, mission_id=1)
        with self.assertRaises(HTTPException):
            db.bulk_delete_ipam_by_ids([1, one, two], actor=actor, audit_action=True)
        with self.root.cursor() as cur:
            cur.execute("SELECT id FROM ipam_entries ORDER BY id")
            self.assertEqual([r[0] for r in cur.fetchall()], [1, one, two])
            cur.execute("ALTER TABLE audit_log ADD CONSTRAINT reject_audit CHECK (false) NOT VALID")
        with self.assertRaises(psycopg2.Error):
            clear_ipam_field(db, one, "system_name", "one", actor, audit_action=True)
        with self.assertRaises(psycopg2.Error):
            db.bulk_delete_ipam_by_ids([1, one], actor=actor, audit_action=True)
        with self.root.cursor() as cur:
            cur.execute("SELECT system_name FROM ipam_entries WHERE id=%s", (one,))
            self.assertEqual(cur.fetchone()[0], "one")
            cur.execute("SELECT count(*) FROM ipam_entries")
            self.assertEqual(cur.fetchone()[0], 3)
            cur.execute("ALTER TABLE audit_log DROP CONSTRAINT reject_audit")
        self.assertTrue(clear_ipam_field(db, one, "system_name", "one", actor, audit_action=True))
        with self.assertRaises(ValueError):
            db.bulk_delete_ipam_by_ids([1, one, two], actor=actor, mission_id=1, audit_action=True)
        self.assertEqual(db.bulk_delete_ipam_by_ids([one], actor=actor, mission_id=1, audit_action=True), 1)
        with self.root.cursor() as cur:
            cur.execute("SELECT id FROM ipam_entries ORDER BY id")
            self.assertEqual([r[0] for r in cur.fetchall()], [1, two])
            cur.execute("SELECT action, actor_id FROM audit_log ORDER BY id")
            self.assertEqual(cur.fetchall(), [("update_ipam_entry", 10), ("bulk_delete_ipam", 10)])

    def test_subnet_deletes_only_selected_origin_and_rolls_back_audit_failure(self):
        db = self.prepare_inventory()
        self.migrate()
        actor = {"id": 10, "name": "Actor", "email": "actor@example.invalid"}
        with self.root.cursor() as cur:
            cur.execute("""INSERT INTO ipam_entries(network, network_location, origin_mission_id)
                VALUES ('198.51.100.0/30','Site',NULL), ('198.51.100.1','Site',NULL),
                       ('198.51.100.0/30','Site',1), ('198.51.100.1','Site',1),
                       ('198.51.100.0/30','Site',2), ('198.51.100.1','Site',2)
                RETURNING id""")
            ids = [row[0] for row in cur.fetchall()]
        with self.assertRaises(AmbiguousSubnetError):
            delete_subnet_entries_by_identity(db, '198.51.100.0/30', 'Site', actor=actor)
        with self.assertRaises(HTTPException):
            delete_subnet_entries_by_identity(db, '198.51.100.0/30', 'Site', ids[4], actor=actor)
        self.assertIsNone(delete_subnet_entries_by_identity(
            db, '198.51.100.0/30', 'Site', ids[2], actor=actor, mission_id=2))
        with self.root.cursor() as cur:
            cur.execute("ALTER TABLE audit_log ADD CONSTRAINT reject_audit CHECK (false) NOT VALID")
        with self.assertRaises(psycopg2.Error):
            delete_subnet_entries_by_identity(db, '198.51.100.0/30', 'Site', ids[2],
                                              actor=actor, audit_action=True)
        with self.root.cursor() as cur:
            cur.execute("SELECT count(*) FROM ipam_entries WHERE id = ANY(%s)", (ids,))
            self.assertEqual(cur.fetchone()[0], 6)
            cur.execute("ALTER TABLE audit_log DROP CONSTRAINT reject_audit")
        self.assertEqual(delete_subnet_entries_by_identity(
            db, '198.51.100.0/30', 'Site', actor=actor, mission_id=1, audit_action=True), 2)
        with self.root.cursor() as cur:
            cur.execute("SELECT id FROM ipam_entries WHERE id = ANY(%s) ORDER BY id", (ids,))
            self.assertEqual([r[0] for r in cur.fetchall()], [ids[0], ids[1], ids[4], ids[5]])
        self.assertEqual(delete_subnet_entries_by_identity(db, '198.51.100.0/30', 'Site', ids[0],
                                                          actor=actor, audit_action=True), 2)

    def test_bulk_delete_waits_for_revocation_before_authorizing(self):
        db = self.prepare_inventory()
        self.migrate()
        with self.root.cursor() as cur:
            cur.execute("""INSERT INTO hunt_operations VALUES (7, 10);
                INSERT INTO mission_hunts VALUES (1, 7, TRUE);
                DELETE FROM mission_members WHERE mission_id=1 AND analyst_id=11;
                INSERT INTO hunt_team_members VALUES (7, 11);
                INSERT INTO ipam_entries(network, network_location, origin_mission_id)
                    VALUES ('192.0.2.20', 'Synthetic site', 1) RETURNING id""")
            entry_id = cur.fetchone()[0]
        revoke = self.connect()
        with revoke.cursor() as cur:
            cur.execute("SELECT id FROM hunt_operations WHERE id=7 FOR UPDATE")
            cur.execute("DELETE FROM hunt_team_members WHERE hunt_id=7 AND analyst_id=11")
        started = threading.Event()
        def delete():
            started.set()
            return db.bulk_delete_ipam_by_ids([1, entry_id], actor={"id": 11})
        with ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(delete)
            try:
                self.assertTrue(started.wait(5))
                time.sleep(0.2)
                self.assertFalse(future.done())
            finally:
                revoke.commit()
            with self.assertRaises(HTTPException):
                future.result(timeout=5)
        with self.root.cursor() as cur:
            cur.execute("SELECT count(*) FROM ipam_entries WHERE id = ANY(%s)", ([1, entry_id],))
            self.assertEqual(cur.fetchone()[0], 2)

    def test_subnet_rechecks_identity_after_waiting_for_origin_lock(self):
        db = self.prepare_inventory()
        self.migrate()
        with self.root.cursor() as cur:
            cur.execute("""INSERT INTO hunt_operations VALUES (7, 10);
                INSERT INTO mission_hunts VALUES (1, 7, TRUE);
                INSERT INTO ipam_entries(network, network_location, origin_mission_id)
                    VALUES ('198.51.100.0/30', 'Site', 1),
                           ('198.51.100.1', 'Site', 1) RETURNING id""")
            subnet, host = [row[0] for row in cur.fetchall()]
        blocker = self.connect()
        with blocker.cursor() as cur:
            cur.execute("SELECT id FROM hunt_operations WHERE id=7 FOR UPDATE")
        started = threading.Event()
        def delete():
            started.set()
            return delete_subnet_entries_by_identity(db, '198.51.100.0/30', 'Site', subnet, actor={"id": 10})
        with ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(delete)
            try:
                self.assertTrue(started.wait(5))
                time.sleep(0.2)
                self.assertFalse(future.done())
                with self.root.cursor() as cur:
                    cur.execute("UPDATE ipam_entries SET network='198.51.100.4/30' WHERE id=%s", (subnet,))
            finally:
                blocker.commit()
            self.assertIsNone(future.result(timeout=5))
        with self.root.cursor() as cur:
            cur.execute("SELECT count(*) FROM ipam_entries WHERE id = ANY(%s)", ([subnet, host],))
            self.assertEqual(cur.fetchone()[0], 2)

    def test_scoped_delete_routes_preserve_admin_requirement(self):
        db = self.prepare_inventory()
        self.migrate()
        with self.root.cursor() as cur:
            cur.execute("""INSERT INTO ipam_entries(network, network_location, origin_mission_id)
                VALUES ('198.51.100.0/30', 'Site', 1), ('198.51.100.1', 'Site', 1) RETURNING id""")
            subnet, host = [row[0] for row in cur.fetchall()]
        source = (Path(__file__).resolve().parents[1] / "main.py").read_text(encoding="utf-8")
        selected = {"delete_subnet_entries", "bulk_delete_ipam_entries"}
        nodes = [node for node in ast.parse(source).body
                 if isinstance(node, ast.AsyncFunctionDef) and node.name in selected]
        for node in nodes:
            node.decorator_list = []
        module = ast.Module(body=[ast.ImportFrom(module="__future__",
                            names=[ast.alias(name="annotations")], level=0)] + nodes, type_ignores=[])
        ast.fix_missing_locations(module)
        current = [SimpleNamespace(analyst_id=10, analyst_name="Actor", email="actor@example.invalid",
                                   is_admin=False)]
        env = {"db": db, "get_current_user": lambda token: current[0] if token else None,
               "Cookie": Cookie, "Query": Query, "HTTPException": HTTPException,
               "logger": logging.getLogger("ipam-delete-route-test"),
               "AmbiguousSubnetError": AmbiguousSubnetError,
               "delete_subnet_entries_by_identity": delete_subnet_entries_by_identity}
        exec(compile(module, "ipam-delete-route-test", "exec"), env)
        async def exercise():
            bulk = IPAMBulkDeleteRequest(ids=[subnet, host])
            request = IPAMSubnetDeleteRequest(entry_id=subnet, network="198.51.100.0/30",
                                              network_location="Site")
            for name, argument in (("bulk_delete_ipam_entries", bulk), ("delete_subnet_entries", request)):
                with self.assertRaises(HTTPException) as denied:
                    await env[name](argument, session_token="test", mission_id=1)
                self.assertEqual(denied.exception.status_code, 403)
            current[0].is_admin = True
            current[0].analyst_id = 99
            with self.assertRaises(HTTPException) as denied:
                await env["bulk_delete_ipam_entries"](bulk, session_token="test", mission_id=1)
            self.assertEqual(denied.exception.status_code, 403)
            current[0].analyst_id = 10
            self.assertEqual((await env["delete_subnet_entries"](
                request, session_token="test", mission_id=1))["deleted"], 2)
        asyncio.run(exercise())

    def test_merge_reuses_mapped_scope_and_remaps_children_even_on_race(self):
        self.migrate()
        with self.root.cursor() as cur:
            cur.execute("""CREATE SEQUENCE mission_test_seq START 20;
                ALTER TABLE missions ALTER COLUMN id SET DEFAULT nextval('mission_test_seq');
                ALTER TABLE ipam_entries ADD imported_from text, ADD imported_at timestamp;
                CREATE TABLE analyst_profiles (id serial PRIMARY KEY, email text UNIQUE,
                    imported_from text, imported_at timestamp);
                CREATE TABLE mission_assets (id serial PRIMARY KEY, mission_id integer, asset_id integer);""")
        dump = """
            INSERT INTO analyst_profiles (id, email) VALUES (101, 'source@example.invalid');
            INSERT INTO missions (id, owner_id, visibility) VALUES (1, 101, 'shared');
            INSERT INTO ipam_entries (id, network, network_location, origin_mission_id) VALUES (100, '192.0.2.10', 'Synthetic site', 1);
            INSERT INTO ipam_entries (id, network, network_location, origin_mission_id) VALUES (101, '192.0.2.10', 'Synthetic site', 1);
            INSERT INTO mission_assets (id, mission_id, asset_id) VALUES (1000, 1, 100);
            INSERT INTO mission_assets (id, mission_id, asset_id) VALUES (1001, 1, 101);
        """
        class RaceCursor:
            def __init__(self, cursor):
                self.cursor = cursor
                self.lookups = 0
                self.hide = False
                self.hidden_rows = []
                self.conflicts = []

            def execute(self, query, *args):
                if isinstance(query, str) and "WHERE c.relkind = 'S'" in query:
                    query += " AND t.relnamespace = current_schema()::regnamespace"
                if isinstance(query, str) and "AND origin_mission_id = %s" in query:
                    self.lookups += 1
                    self.hide = self.lookups == 2
                else:
                    self.hide = False
                try:
                    return self.cursor.execute(query, *args)
                except psycopg2.errors.UniqueViolation as exc:
                    self.conflicts.append(exc.diag.constraint_name)
                    raise

            def fetchall(self):
                rows = self.cursor.fetchall()
                if self.hide:
                    self.hide = False
                    self.hidden_rows = rows
                    return []
                return rows

            def __getattr__(self, name):
                return getattr(self.cursor, name)
        with self.connect() as conn:
            with conn.cursor() as cur:
                wrapped = RaceCursor(cur)
                result = DatabaseManager({})._import_merge(
                    dump, wrapped, conn, {"tables_processed": {}, "errors": []}, "synthetic-source")
                self.assertEqual(result, (5, 1, 0))
                self.assertEqual(wrapped.lookups, 3)
                self.assertEqual(len(wrapped.hidden_rows), 1)
                self.assertEqual(wrapped.conflicts, ['ipam_entries_network_location_key'])
                cur.execute("""SELECT a.asset_id, e.origin_mission_id, a.mission_id
                               FROM mission_assets a JOIN ipam_entries e ON e.id=a.asset_id
                               ORDER BY a.id""")
                links = cur.fetchall()
                self.assertEqual(len(links), 2)
                self.assertEqual(links[0], links[1])
                self.assertEqual(links[0][1:], (20, 20))
                cur.execute("SELECT origin_mission_id FROM ipam_entries WHERE id=1")
                self.assertIsNone(cur.fetchone()[0])
            conn.rollback()

    def test_upgrade_scoped_uniqueness_and_legacy_conflict_target(self):
        self.migrate()
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT network, network_location, system_name, origin_mission_id FROM ipam_entries")
                self.assertEqual(cur.fetchall(), [("192.0.2.10", "Synthetic site", "legacy", None)])
                cur.execute("""INSERT INTO ipam_entries (network, network_location, origin_mission_id)
                               VALUES ('192.0.2.10', 'Synthetic site', 1),
                                      ('192.0.2.10', 'Synthetic site', 2)""")
                cur.execute("""INSERT INTO ipam_entries (network, network_location, origin_mission_id)
                               VALUES ('192.0.2.10', 'Synthetic site', NULL)
                               ON CONFLICT (network, network_location, origin_mission_id) DO NOTHING RETURNING id""")
                self.assertIsNone(cur.fetchone())
                cur.execute("""INSERT INTO ipam_entries (network, network_location, origin_mission_id)
                               VALUES ('192.0.2.10', 'Synthetic site', 1)
                               ON CONFLICT (network, network_location, origin_mission_id) DO NOTHING RETURNING id""")
                self.assertIsNone(cur.fetchone())
        for origin in (None, 1, 2):
            with self.subTest(origin=origin), self.connect() as conn:
                with self.assertRaises(psycopg2.errors.UniqueViolation):
                    with conn.cursor() as cur:
                        cur.execute("""INSERT INTO ipam_entries (network, network_location, origin_mission_id)
                                       VALUES ('192.0.2.10', 'Synthetic site', %s)""", (origin,))
                conn.rollback()
        with self.connect() as conn:
            with self.assertRaises(psycopg2.errors.InvalidColumnReference):
                with conn.cursor() as cur:
                    cur.execute("""INSERT INTO ipam_entries (network, network_location)
                                   VALUES ('192.0.2.11', 'Synthetic site')
                                   ON CONFLICT (network, network_location) DO NOTHING""")
            conn.rollback()

    def test_bootstrap_does_not_readd_two_column_key_or_delete_cross_scope_rows(self):
        self.migrate()
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute("""INSERT INTO ipam_entries (network, network_location, origin_mission_id)
                               VALUES ('192.0.2.10', 'Synthetic site', 1)""")
                # This is the legacy bootstrap block; migration preserves its
                # expected name so the destructive fallback is not reached.
                cur.execute("""DO $$ BEGIN
                    IF NOT EXISTS (SELECT 1 FROM information_schema.table_constraints
                        WHERE table_name='ipam_entries'
                          AND constraint_name='ipam_entries_network_location_key') THEN
                        DELETE FROM ipam_entries a USING ipam_entries b
                        WHERE a.id < b.id AND a.network = b.network AND a.network_location = b.network_location;
                        ALTER TABLE ipam_entries ADD CONSTRAINT ipam_entries_network_location_key
                            UNIQUE(network, network_location);
                    END IF;
                END $$;""")
                cur.execute(self.migration)
                cur.execute("SELECT count(*) FROM ipam_entries WHERE network='192.0.2.10'")
                self.assertEqual(cur.fetchone()[0], 2)

    def test_origin_guard_immutability_and_visibility(self):
        self.migrate()
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute("""INSERT INTO ipam_entries (network, network_location, origin_mission_id)
                               VALUES ('192.0.2.20', 'Synthetic site', 1)""")
        for statement in (
            "INSERT INTO ipam_entries (network, network_location, origin_mission_id) VALUES ('192.0.2.21', 'Synthetic site', 3)",
            "INSERT INTO ipam_entries (network, network_location, origin_mission_id) VALUES ('192.0.2.21', 'Synthetic site', 999)",
            "UPDATE ipam_entries SET origin_mission_id = 1 WHERE system_name = 'legacy'",
            "UPDATE ipam_entries SET origin_mission_id = NULL WHERE origin_mission_id = 1",
            "UPDATE missions SET visibility = 'restricted' WHERE id = 1",
            "DELETE FROM missions WHERE id = 1",
        ):
            with self.subTest(statement=statement), self.connect() as conn:
                with self.assertRaises(psycopg2.Error):
                    with conn.cursor() as cur:
                        cur.execute(statement)
                conn.rollback()
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute("UPDATE missions SET archived_at = now() WHERE id = 1")
                cur.execute("UPDATE ipam_entries SET system_name = 'still present' WHERE origin_mission_id = 1")
                cur.execute("SELECT count(*) FROM ipam_entries")
                self.assertEqual(cur.fetchone()[0], 2)

    def test_origin_insert_serializes_with_visibility_changes(self):
        self.migrate()
        first = self.connect()
        second = self.connect()
        try:
            with first.cursor() as cur:
                cur.execute("""INSERT INTO ipam_entries (network, network_location, origin_mission_id)
                               VALUES ('192.0.2.21', 'Synthetic site', 1)""")
            with second.cursor() as cur:
                cur.execute("SET LOCAL lock_timeout = '250ms'")
                with self.assertRaises(psycopg2.errors.LockNotAvailable):
                    cur.execute("UPDATE missions SET visibility = 'restricted' WHERE id = 1")
            second.rollback()
            first.commit()
            with second.cursor() as cur:
                with self.assertRaises(psycopg2.Error):
                    cur.execute("UPDATE missions SET visibility = 'restricted' WHERE id = 1")
            second.rollback()
        finally:
            first.rollback()
            second.rollback()

    def test_existing_mission_authorization_helper_is_required_by_callers(self):
        self.migrate()
        for mission, actor, expected in ((1, 10, None), (1, 11, None), (1, 20, 403),
                                         (3, 20, 404), (3, 11, 409), (4, 10, 409), (999, 10, 404)):
            with self.subTest(mission=mission, actor=actor), self.connect() as conn:
                with conn.cursor(cursor_factory=RealDictCursor) as cur:
                    if expected is None:
                        require_shared_origin(cur, mission, actor)
                    else:
                        with self.assertRaises(HTTPException) as error:
                            require_shared_origin(cur, mission, actor)
                        self.assertEqual(error.exception.status_code, expected)

    def test_unknown_legacy_unique_index_fails_without_modifying_data(self):
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute("CREATE UNIQUE INDEX custom_legacy_unique ON ipam_entries (network, network_location)")
        with self.connect() as conn:
            with self.assertRaisesRegex(psycopg2.Error, "Unknown two-column IPAM unique index"):
                with conn.cursor() as cur:
                    cur.execute(self.migration)
            conn.rollback()
            with conn.cursor() as cur:
                cur.execute("SELECT system_name FROM ipam_entries")
                self.assertEqual(cur.fetchall(), [("legacy",)])
                cur.execute("""SELECT count(*) FROM information_schema.columns
                               WHERE table_schema = current_schema() AND table_name = 'ipam_entries'
                               AND column_name = 'origin_mission_id'""")
                self.assertEqual(cur.fetchone()[0], 0)

    def test_partial_legacy_unique_index_is_not_silently_kept(self):
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute("""CREATE UNIQUE INDEX custom_legacy_partial
                    ON ipam_entries (network, network_location) WHERE network_location = 'Synthetic site'""")
        with self.connect() as conn:
            with self.assertRaisesRegex(psycopg2.Error, "Unknown two-column IPAM unique index"):
                with conn.cursor() as cur:
                    cur.execute(self.migration)
            conn.rollback()


if __name__ == "__main__":
    unittest.main()
