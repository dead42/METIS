"""Ownership regressions. Run with unittest and an explicitly disposable DSN."""
import os
import ast
import asyncio
import csv
import io
import json
import logging
import pathlib
import re
import sys
import unittest
import uuid
from datetime import datetime
from types import SimpleNamespace

import psycopg2

BACKEND = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND))

from database import DatabaseHandler
from db_management import DatabaseManager
from models import IPAMEntryCreate, IPAMEntryUpdate
import models
from pydantic import ValidationError
from fastapi import Cookie, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import JSONResponse, StreamingResponse
from helpers import serialize_datetime_fields


class OwnershipModelTests(unittest.TestCase):
    def test_explicit_null_and_strict_ids(self):
        self.assertNotIn('owner_analyst_id', IPAMEntryUpdate().model_fields_set)
        self.assertIn('owner_analyst_id', IPAMEntryUpdate(owner_analyst_id=None).model_fields_set)
        for value in (0, -1, True, '3'):
            with self.subTest(value=value), self.assertRaises(ValidationError):
                IPAMEntryCreate(network='192.0.2.1', network_location='Test', owner_analyst_id=value)


@unittest.skipUnless(os.getenv('METIS_TEST_DATABASE_DSN'), 'disposable database DSN required')
class OwnershipDatabaseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dsn = os.environ['METIS_TEST_DATABASE_DSN']
        cls.schema = 'ownership_' + uuid.uuid4().hex
        conn = psycopg2.connect(cls.dsn)
        conn.autocommit = True
        with conn.cursor() as cur:
            cur.execute(f'CREATE SCHEMA "{cls.schema}"')
            cur.execute(f'SET search_path TO "{cls.schema}"')
            cur.execute("""
                CREATE TABLE analyst_profiles (
                    id SERIAL PRIMARY KEY, email TEXT UNIQUE, first_name TEXT,
                    last_name TEXT, team_name TEXT, location TEXT, registration_status TEXT DEFAULT 'approved');
                CREATE TABLE ipam_entries (
                    id SERIAL PRIMARY KEY, network TEXT NOT NULL, network_location TEXT NOT NULL,
                    system_name TEXT, vlan INTEGER, interface TEXT, device_type TEXT, os TEXT,
                    description TEXT, has_elastic BOOLEAN, has_hx BOOLEAN, has_sysmon BOOLEAN,
                    has_vuln_scan BOOLEAN, has_ktc BOOLEAN, mac_address TEXT, comments JSONB DEFAULT '[]',
                    criticality TEXT, security_zone TEXT, gateway TEXT, dhcp_enabled BOOLEAN,
                    dhcp_range_start TEXT, dhcp_range_end TEXT, dns_primary TEXT, dns_secondary TEXT,
                    os_hash TEXT, baseline_os_hash TEXT, entry_origin TEXT, origin_metadata JSONB,
                    updated_by TEXT, do_not_scan BOOLEAN, last_active_scan_at TIMESTAMP,
                    discovered_open_ports JSONB, scan_confidence_summary JSONB,
                    created_at TIMESTAMP DEFAULT now(), updated_at TIMESTAMP DEFAULT now(),
                    imported_from TEXT, imported_at TIMESTAMP, UNIQUE(network, network_location));
                CREATE TABLE audit_log (
                    id SERIAL PRIMARY KEY, action TEXT, category TEXT, actor_id INTEGER,
                    actor_name TEXT, actor_email TEXT, target_type TEXT, target_id INTEGER,
                    target_name TEXT, details JSONB, ip_address TEXT, created_at TIMESTAMP DEFAULT now());
                INSERT INTO analyst_profiles(id,email) VALUES
                    (1,'actor@example.test'), (2,'owner@example.test'), (3,'other@example.test');
                SELECT setval(pg_get_serial_sequence('analyst_profiles','id'), 3);
                INSERT INTO ipam_entries(network,network_location) VALUES ('192.0.2.1','Test');
            """)
            cur.execute((BACKEND / 'migrations' / '0017_ipam_analyst_ownership.sql').read_text())
            cur.execute((BACKEND / 'migrations' / '0018_ipam_asset_freshness.sql').read_text())
            cur.execute((BACKEND / 'migrations' / '0019_ipam_identity_history.sql').read_text())
        conn.close()
        cls.db = DatabaseHandler.__new__(DatabaseHandler)
        cls.db.get_connection = lambda: psycopg2.connect(cls.dsn, options=f'-c search_path={cls.schema}')
        cls.db.return_connection = lambda connection: connection.close()
        cls.actor = {'id': 1, 'name': 'Actor', 'email': 'actor@example.test'}

    @classmethod
    def tearDownClass(cls):
        with psycopg2.connect(cls.dsn) as conn, conn.cursor() as cur:
            cur.execute(f'DROP SCHEMA "{cls.schema}" CASCADE')

    def test_a_legacy_unknown_and_missing_filter(self):
        self.assertIsNone(self.db.get_ipam_entry(1)['owner_analyst_id'])
        self.assertEqual(self.db.get_ipam_entry(1)['freshness_status'], 'unknown')
        with self.db.get_connection() as conn, conn.cursor() as cur:
            cur.execute("UPDATE ipam_entries SET entry_origin = %s, origin_metadata = %s WHERE id = 1",
                        ('passive_discovery', json.dumps({'source': 'fixture'})))
        self.assertIn(1, [r['id'] for r in self.db.get_all_ipam_entries(missing_owner=True)['entries']])
        entry = next(r for r in self.db.get_all_ipam_entries(missing_owner=True)['entries'] if r['id'] == 1)
        self.assertEqual((entry['entry_origin'], entry['origin_metadata']), ('passive_discovery', {'source': 'fixture'}))
        with self.db.get_connection() as conn, conn.cursor() as cur:
            cur.execute("INSERT INTO ipam_entries (network, network_location) VALUES ('192.0.2.99', '  ') RETURNING id")
            missing_id = cur.fetchone()[0]
        self.assertIn(missing_id, [r['id'] for r in self.db.get_all_ipam_entries(missing_location=True)['entries']])
        self.assertNotIn(missing_id, [r['id'] for r in self.db.get_all_ipam_entries(missing_location=False)['entries']])

    def test_inventory_freshness_uses_observations_not_edits(self):
        with self.db.get_connection() as conn, conn.cursor() as cur:
            cur.execute("""INSERT INTO ipam_entries (network, network_location, last_observed_at)
                VALUES ('198.51.100.1', 'Test', now() - interval '89 days'),
                       ('198.51.100.2', 'Test', now() - interval '90 days'),
                       ('198.51.100.3', 'Test', now() + interval '1 day')
                RETURNING id""")
            fresh, stale, future = [row[0] for row in cur.fetchall()]
        by_id = {item['id']: item for item in self.db.get_all_ipam_entries()['entries']}
        self.assertEqual(by_id[fresh]['freshness_status'], 'fresh')
        self.assertEqual(by_id[stale]['freshness_status'], 'stale')
        self.assertEqual(by_id[future]['freshness_status'], 'unknown')
        self.assertEqual(self.db.get_ipam_entry(stale)['freshness_status'], 'stale')
        self.assertEqual(self.db.get_ipam_entry(future)['freshness_status'], 'unknown')
        self.assertEqual(self.db.get_ipam_entry_by_network('198.51.100.3', 'Test')['freshness_status'], 'unknown')
        self.assertIn(fresh, [row['id'] for row in self.db.get_all_ipam_entries(freshness_status='fresh')['entries']])
        self.assertNotIn(stale, [row['id'] for row in self.db.get_all_ipam_entries(freshness_status='fresh')['entries']])
        self.assertIn(stale, [row['id'] for row in self.db.get_all_ipam_entries(freshness_status='stale')['entries']])
        self.assertNotIn(fresh, [row['id'] for row in self.db.get_all_ipam_entries(freshness_status='unknown')['entries']])
        self.assertIn(future, [row['id'] for row in self.db.get_all_ipam_entries(freshness_status='unknown')['entries']])
        self.assertNotIn(future, [row['id'] for row in self.db.get_all_ipam_entries(freshness_status='fresh')['entries']])

    def test_identity_edit_actor_and_topology_row_version(self):
        entry = self.db.create_ipam_entry('203.0.113.200', 'Test', owner_analyst_id=2, actor=self.actor)
        before = next(row for row in self.db.get_all_ipam_entries_basic() if row['id'] == entry)
        self.assertTrue(self.db.update_ipam_entry(
            entry, mac_address='02:00:00:00:00:01', actor=self.actor, track_changes=False))
        after = next(row for row in self.db.get_all_ipam_entries_basic() if row['id'] == entry)
        self.assertNotEqual(before['topology_inventory_version'], after['topology_inventory_version'])
        with self.db.get_connection() as conn, conn.cursor() as cur:
            cur.execute("""SELECT actor_id, actor_name, details FROM audit_log
                           WHERE action='ipam_identity_changed' AND target_id=%s""", (entry,))
            actor_id, actor_name, details = cur.fetchone()
        self.assertEqual((actor_id, actor_name), (1, 'Actor'))
        self.assertEqual(details['previous']['assigned_analyst_id'], 2)
        self.assertEqual(details['current']['assigned_analyst_id'], 2)

    def test_location_rename_history_records_actor_and_rolls_back_with_history_failure(self):
        with self.db.get_connection() as conn, conn.cursor() as cur:
            cur.execute("""CREATE TABLE ipam_locations
                (id serial PRIMARY KEY, name text, updated_at timestamp);
                INSERT INTO ipam_locations(name) VALUES ('Rename Test') RETURNING id""")
            location_id = cur.fetchone()[0]
        try:
            entry = self.db.create_ipam_entry(
                '203.0.113.201', 'Rename Test', owner_analyst_id=2, actor=self.actor)
            self.assertTrue(self.db.update_ipam_location(location_id, {'name': 'Renamed'}, actor=self.actor))
            with self.db.get_connection() as conn, conn.cursor() as cur:
                cur.execute("""SELECT actor_id, details FROM audit_log
                               WHERE action='ipam_identity_changed' AND target_id=%s""", (entry,))
                actor_id, details = cur.fetchone()
                self.assertEqual(actor_id, 1)
                self.assertEqual(details['current']['assigned_analyst_id'], 2)
                cur.execute("""ALTER TABLE audit_log ADD CONSTRAINT reject_identity
                               CHECK (action <> 'ipam_identity_changed') NOT VALID""")
            self.assertFalse(self.db.update_ipam_location(location_id, {'name': 'Rejected'}, actor=self.actor))
            with self.db.get_connection() as conn, conn.cursor() as cur:
                cur.execute('SELECT name FROM ipam_locations WHERE id=%s', (location_id,))
                self.assertEqual(cur.fetchone()[0], 'Renamed')
                cur.execute('SELECT network_location FROM ipam_entries WHERE id=%s', (entry,))
                self.assertEqual(cur.fetchone()[0], 'Renamed')
        finally:
            with self.db.get_connection() as conn, conn.cursor() as cur:
                cur.execute('ALTER TABLE audit_log DROP CONSTRAINT IF EXISTS reject_identity')
                cur.execute('DROP TABLE ipam_locations')

    def test_b_create_update_clear_and_audit(self):
        entry = self.db.create_ipam_entry('192.0.2.2', 'Test', owner_analyst_id=2, actor=self.actor)
        self.assertEqual(self.db.get_ipam_entry(entry)['owner_analyst_id'], 2)
        self.assertIn(entry, [r['id'] for r in self.db.get_all_ipam_entries(missing_owner=False)['entries']])
        with self.assertRaises(psycopg2.IntegrityError) as error:
            with self.db.get_connection() as conn, conn.cursor() as cur:
                cur.execute('DELETE FROM analyst_profiles WHERE id = 2')
        self.assertIn(error.exception.pgcode, ('23001', '23503'))
        self.assertTrue(self.db.update_ipam_entry(entry, system_name='Host', analyst_name='Actor'))
        self.assertEqual(self.db.get_ipam_entry(entry)['owner_analyst_id'], 2)
        self.assertTrue(self.db.update_ipam_entry(entry, owner_analyst_id=3, actor=self.actor))
        self.assertTrue(self.db.update_ipam_entry(entry, owner_analyst_id=None, actor=self.actor))
        self.assertIsNone(self.db.get_ipam_entry(entry)['owner_analyst_id'])
        events = self.db.get_ipam_entry_history(entry)
        transitions = {(e['details']['old_owner_analyst_id'], e['details']['new_owner_analyst_id'])
                       for e in events}
        self.assertEqual(transitions, {(None, 2), (2, 3), (3, None)})
        self.assertTrue(all(e['actor_id'] == 1 for e in events))

    def test_c_bad_reference_and_audit_failure_roll_back(self):
        with self.assertRaises(ValueError):
            self.db.update_ipam_entry(1, owner_analyst_id=999, actor=self.actor)
        with self.db.get_connection() as conn, conn.cursor() as cur:
            cur.execute("INSERT INTO analyst_profiles(id,email,registration_status) VALUES (10,'pending@example.test','pending')")
        with self.assertRaises(ValueError):
            self.db.update_ipam_entry(1, owner_analyst_id=10, actor=self.actor)
        with self.db.get_connection() as conn, conn.cursor() as cur:
            cur.execute("ALTER TABLE audit_log ADD CONSTRAINT reject_owner CHECK (action <> 'ipam_owner_changed') NOT VALID")
        try:
            with self.assertRaises(psycopg2.Error):
                self.db.update_ipam_entry(1, owner_analyst_id=2, actor=self.actor)
            self.assertIsNone(self.db.get_ipam_entry(1)['owner_analyst_id'])
            with self.assertRaises(psycopg2.Error):
                self.db.create_ipam_entry('192.0.2.33', 'Test', owner_analyst_id=2, actor=self.actor)
            self.assertIsNone(self.db.get_ipam_entry_by_network('192.0.2.33', 'Test'))
            result = self.db.bulk_upsert_ipam_entries([{
                'network': '192.0.2.34', 'network_location': 'Test',
                'owner_analyst_email': 'owner@example.test'}], actor=self.actor)
            self.assertEqual((result['created'], result['errored']), (0, 1))
            self.assertIsNone(self.db.get_ipam_entry_by_network('192.0.2.34', 'Test'))
        finally:
            with self.db.get_connection() as conn, conn.cursor() as cur:
                cur.execute('ALTER TABLE audit_log DROP CONSTRAINT reject_owner')

    def test_d_import_email_and_explicit_clear(self):
        row = {'network': '192.0.2.4', 'network_location': 'Test',
               'owner_analyst_email': 'owner@example.test'}
        result = self.db.bulk_upsert_ipam_entries([row], actor=self.actor)
        self.assertEqual(result['created'], 1)
        entry = self.db.get_ipam_entry_by_network('192.0.2.4', 'Test')
        self.assertEqual(entry['owner_analyst_id'], 2)
        row['owner_analyst_email'] = 'not-registered@example.test'
        result = self.db.bulk_upsert_ipam_entries([row], mode='upsert', actor=self.actor)
        self.assertEqual(result['errored'], 1)
        self.assertEqual(self.db.get_ipam_entry(entry['id'])['owner_analyst_id'], 2)
        row['owner_analyst_email'] = ''
        self.db.bulk_upsert_ipam_entries([row], mode='upsert', actor=self.actor)
        self.assertEqual(self.db.get_ipam_entry(entry['id'])['owner_analyst_id'], 2)
        row['owner_analyst_email'] = '__CLEAR__'
        self.db.bulk_upsert_ipam_entries([row], mode='upsert', actor=self.actor)
        self.assertIsNone(self.db.get_ipam_entry(entry['id'])['owner_analyst_id'])
        self.assertEqual(len(self.db.get_ipam_entry_history(entry['id'])), 2)

    def test_e_backup_merge_maps_and_missing_parent_never_reuses_id(self):
        manager = DatabaseManager({})
        with self.db.get_connection() as conn, conn.cursor() as cur:
            # Source analyst 1 collides with an unrelated destination analyst 1.
            dump = """INSERT INTO analyst_profiles (id, email) VALUES (1, 'owner@example.test');
                INSERT INTO ipam_entries (id, network, network_location, owner_analyst_id)
                VALUES (80, '192.0.2.80', 'Test', 1);
                INSERT INTO audit_log (id,action,category,actor_id,target_type,target_id,details)
                VALUES (20,'ipam_owner_changed','ipam',1,'ipam_entry',80,
                        '{"old_owner_analyst_id":null,"new_owner_analyst_id":1}'::jsonb);"""
            manager._import_merge(dump, cur, conn, {'tables_processed': {}, 'errors': []},
                                  'fixture', merge_users_by_email=True)
            cur.execute("SELECT id, owner_analyst_id FROM ipam_entries WHERE network='192.0.2.80'")
            mapped_entry, mapped_owner = cur.fetchone()
            self.assertEqual(mapped_owner, 2)
            cur.execute("SELECT actor_id,details FROM audit_log WHERE action='ipam_owner_changed' AND target_id=%s",
                        (mapped_entry,))
            actor_id, history = cur.fetchone()
            self.assertEqual((actor_id, history['new_owner_analyst_id']), (2, 2))
            dump = """INSERT INTO ipam_entries (id, network, network_location, owner_analyst_id)
                VALUES (81, '192.0.2.81', 'Test', 1);
                INSERT INTO audit_log (id,action,category,actor_id,target_type,target_id,details)
                VALUES (21,'ipam_owner_changed','ipam',1,'ipam_entry',81,
                        '{"old_owner_analyst_id":null,"new_owner_analyst_id":1}'::jsonb);"""
            details = {'tables_processed': {}, 'errors': []}
            manager._import_merge(dump, cur, conn, details, 'fixture')
            cur.execute("SELECT id, owner_analyst_id FROM ipam_entries WHERE network='192.0.2.81'")
            mapped_entry, mapped_owner = cur.fetchone()
            self.assertIsNone(mapped_owner)
            self.assertGreater(details['null_substituted_fks']['ipam_entries'], 0)
            cur.execute("SELECT actor_id,details FROM audit_log WHERE action='ipam_owner_changed' AND target_id=%s",
                        (mapped_entry,))
            actor_id, history = cur.fetchone()
            self.assertIsNone(actor_id)
            self.assertIsNone(history['new_owner_analyst_id'])
            self.assertEqual(history['unmapped_source_owner_ids']['new_owner_analyst_id'], 1)

    def test_e_scan_freshness_merge_remaps_asset_and_labels_source_ids(self):
        manager = DatabaseManager({})
        with self.db.get_connection() as conn, conn.cursor() as cur:
            dump = """INSERT INTO ipam_entries
                (id, network, network_location, first_observed_at, last_observed_at, freshness_observation_floor_at)
                VALUES (83, '192.0.2.83', 'Test', '2025-03-01T00:00:00Z',
                        '2025-03-02T00:00:00Z', '2025-02-01T00:00:00Z');
                INSERT INTO audit_log (id,action,category,target_type,target_id,details)
                VALUES (23,'active_scan_observation_update','ipam','ipam_entry',83,
                        '{"job_id":11,"scan_result_id":12,"trust":"unauthenticated_corroborative"}'::jsonb);"""
            details = {'tables_processed': {}, 'errors': []}
            manager._import_merge(dump, cur, conn, details, 'synthetic-source')
            cur.execute("""SELECT id, first_observed_at, last_observed_at, freshness_observation_floor_at
                           FROM ipam_entries WHERE network='192.0.2.83'""")
            entry, first, last, floor = cur.fetchone()
            self.assertEqual((first.year, last.day, floor.month), (2025, 2, 2))
            cur.execute("""SELECT details FROM audit_log
                           WHERE action='active_scan_observation_update' AND target_id=%s""", (entry,))
            history = cur.fetchone()[0]
            self.assertEqual(history['source_instance'], 'synthetic-source')
            self.assertEqual((history['source_job_id'], history['source_scan_result_id']), (11, 12))
            self.assertNotIn('job_id', history)
            self.assertNotIn('scan_result_id', history)
            missing = """INSERT INTO audit_log (id,action,category,target_type,target_id,details)
                VALUES (24,'active_scan_observation_update','ipam','ipam_entry',9999,'{}'::jsonb);"""
            details = {'tables_processed': {}, 'errors': []}
            manager._import_merge(missing, cur, conn, details, 'synthetic-source')
            self.assertEqual(details['scan_observation_history_skipped'], 1)

    def test_ipam_identity_history_keeps_actor_and_assigned_analysts_distinct_on_merge(self):
        manager = DatabaseManager({})
        with self.db.get_connection() as conn, conn.cursor() as cur:
            dump = """INSERT INTO analyst_profiles (id, email) VALUES (11, 'actor@example.test');
                INSERT INTO analyst_profiles (id, email) VALUES (12, 'owner@example.test');
                INSERT INTO analyst_profiles (id, email) VALUES (13, 'other@example.test');
                INSERT INTO ipam_entries (id, network, network_location, owner_analyst_id)
                    VALUES (90, '192.0.2.90', 'Test', 12);
                INSERT INTO audit_log
                    (id,action,category,actor_id,target_type,target_id,details)
                    VALUES (90,'ipam_identity_changed','ipam',11,'ipam_entry',90,
                    '{"changed_fields":["network"],"previous":{"network":"192.0.2.89","assigned_analyst_id":12},"current":{"network":"192.0.2.90","assigned_analyst_id":13}}'::jsonb);"""
            details = {'tables_processed': {}, 'errors': []}
            manager._import_merge(dump, cur, conn, details, 'identity-history-source',
                                  merge_users_by_email=True)
            cur.execute("SELECT id FROM ipam_entries WHERE network='192.0.2.90'")
            mapped_entry = cur.fetchone()[0]
            cur.execute("""SELECT actor_id, target_id, details FROM audit_log
                           WHERE action='ipam_identity_changed' AND target_id=%s""", (mapped_entry,))
            actor_id, target_id, history = cur.fetchone()
            self.assertEqual((actor_id, target_id), (1, mapped_entry))
            self.assertEqual(history['previous']['assigned_analyst_id'], 2)
            self.assertEqual(history['current']['assigned_analyst_id'], 3)

    def test_e_imported_scan_review_requires_local_rescan(self):
        manager = DatabaseManager({})
        with self.db.get_connection() as conn, conn.cursor() as cur:
            cur.execute("""CREATE TABLE ipam_scan_jobs (
                               id serial PRIMARY KEY, trigger_type text, status text);
                           CREATE TABLE ipam_scan_results (
                               id serial PRIMARY KEY, job_id integer REFERENCES ipam_scan_jobs,
                               ipam_entry_id integer REFERENCES ipam_entries, ip text, method text,
                               result_json jsonb, review_status text);""")
            dump = """INSERT INTO ipam_entries (id, network, network_location)
                VALUES (84, '192.0.2.84', 'Test');
                INSERT INTO ipam_scan_jobs (id, trigger_type, status) VALUES (10, 'manual', 'completed');
                INSERT INTO ipam_scan_results (id, job_id, ipam_entry_id, ip, method, result_json, review_status)
                VALUES (11,10,84,'192.0.2.84','dns',
                        '{"inventory_snapshot":{"id":84},"identity_candidate":{"system_name":"source"}}'::jsonb,
                        'pending_review');"""
            details = {'tables_processed': {}, 'errors': []}
            manager._import_merge(dump, cur, conn, details, 'synthetic-source')
            cur.execute("""SELECT result_json FROM ipam_scan_results
                           WHERE ip='192.0.2.84' AND review_status='pending_review'""")
            result = cur.fetchone()[0]
            self.assertNotIn('inventory_snapshot', result)
            self.assertEqual(result['inventory_snapshot_review_reason'], 'imported_snapshot_requires_rescan')
            self.assertEqual(result['identity_candidate']['system_name'], 'source')

    def test_f_routes_and_csv_round_trip(self):
        # Compile only the affected route functions; importing main or starting
        # its FastAPI lifespan would initialize the whole application schema.
        source = (BACKEND / 'main.py').read_text(encoding='utf-8')
        tree = ast.parse(source)
        names = {'create_ipam_entry_endpoint', 'update_ipam_entry', 'get_ipam_entries',
                 'import_ipam_excel', 'export_ipam_excel'}
        functions = [node for node in tree.body
                     if isinstance(node, ast.AsyncFunctionDef) and node.name in names]
        for node in functions:
            node.decorator_list = []
        module = ast.Module(body=[ast.ImportFrom(module='__future__', names=[
            ast.alias(name='annotations')], level=0)] + functions, type_ignores=[])
        ast.fix_missing_locations(module)
        user = SimpleNamespace(analyst_id=1, analyst_name='Actor',
                               email='actor@example.test', is_admin=True)
        self.db.add_audit_log = lambda **kwargs: True
        self.db.log_ipam_import = lambda **kwargs: True
        self.db.get_all_device_interfaces = lambda **kwargs: []
        env = dict(vars(models))
        env.update(db=self.db, get_current_user=lambda token: user if token else None,
                   Cookie=Cookie, File=File, Form=Form, Query=Query, HTTPException=HTTPException,
                   JSONResponse=JSONResponse, StreamingResponse=StreamingResponse,
                   serialize_datetime_fields=serialize_datetime_fields,
                   datetime=datetime, csv=csv, io=io, json=json, re=re,
                   logger=logging.getLogger('ownership-route-test'))
        exec(compile(module, str(BACKEND / 'main.py'), 'exec'), env)

        async def run():
            create = env['create_ipam_entry_endpoint']
            update = env['update_ipam_entry']
            payload = IPAMEntryCreate(network='192.0.2.90', network_location='Test',
                                      owner_analyst_id=2)
            response = await create(payload, session_token='test')
            self.assertEqual(response.status_code, 201)
            item = json.loads(response.body)
            self.assertEqual(item['owner_analyst_id'], 2)
            response = await update(item['id'], IPAMEntryUpdate(owner_analyst_id=None),
                                    session_token='test', mission_id=None)
            self.assertIsNone(json.loads(response.body)['owner_analyst_id'])
            with self.assertRaises(HTTPException) as err:
                await create(payload, session_token='test')
            self.assertEqual(err.exception.status_code, 409)
            self.assertIsNone(self.db.get_ipam_entry(item['id'])['owner_analyst_id'])
            duplicate = IPAMEntryCreate(network='192.0.2.90', network_location='Test')
            self.assertEqual((await create(duplicate, session_token='test')).status_code, 200)
            with self.assertRaises(HTTPException) as err:
                await update(item['id'], IPAMEntryUpdate(owner_analyst_id=999), session_token='test', mission_id=None)
            self.assertEqual(err.exception.status_code, 422)
            with self.db.get_connection() as conn, conn.cursor() as cur:
                cur.execute("ALTER TABLE audit_log ADD CONSTRAINT reject_owner CHECK (action <> 'ipam_owner_changed') NOT VALID")
            try:
                with self.assertRaises(HTTPException) as err:
                    await create(IPAMEntryCreate(network='192.0.2.94', network_location='Test',
                                                 owner_analyst_id=2), session_token='test')
                self.assertEqual(err.exception.status_code, 500)
                self.assertIsNone(self.db.get_ipam_entry_by_network('192.0.2.94', 'Test'))
            finally:
                with self.db.get_connection() as conn, conn.cursor() as cur:
                    cur.execute('ALTER TABLE audit_log DROP CONSTRAINT reject_owner')
            with self.assertRaises(HTTPException) as err:
                await create(payload, session_token=None)
            self.assertEqual(err.exception.status_code, 401)

            data = ('Network,Owner Analyst Email\n'
                    '192.0.2.91,owner@example.test\n'
                    '192.0.2.92,unknown@example.test\n').encode()
            upload = UploadFile(filename='owners.csv', file=io.BytesIO(data))
            preview = await env['import_ipam_excel'](file=upload, network_location='Test',
                        dry_run=True, apply=False, mode='upsert', session_token='test')
            self.assertIsNone(preview['preview'][0]['owner_error'])
            self.assertTrue(preview['preview'][1]['owner_error'])
            upload = UploadFile(filename='owners.csv', file=io.BytesIO(data))
            applied = await env['import_ipam_excel'](file=upload, network_location='Test',
                        dry_run=False, apply=True, mode='upsert', session_token='test')
            self.assertEqual((applied['created'], applied['errored']), (1, 1))
            self.assertEqual(self.db.get_ipam_entry_by_network('192.0.2.91', 'Test')['owner_analyst_id'], 2)
            export_like = ('Network,First Observed At,Last Observed At,Freshness Status\n'
                           '192.0.2.93,2025-01-01T00:00:00Z,2026-01-01T00:00:00Z,fresh\n').encode()
            upload = UploadFile(filename='freshness.csv', file=io.BytesIO(export_like))
            await env['import_ipam_excel'](file=upload, network_location='Test',
                        dry_run=False, apply=True, mode='upsert', session_token='test')
            imported = self.db.get_ipam_entry_by_network('192.0.2.93', 'Test')
            self.assertIsNone(imported['last_observed_at'])
            self.assertEqual(imported['freshness_status'], 'unknown')
            response = await env['export_ipam_excel'](search='192.0.2.91', network_location=None,
                        vlan=None, device_type=None, os_filter=None, format='csv', session_token='test')
            content = b''.join([chunk async for chunk in response.body_iterator]).decode('utf-8-sig')
            rows = list(csv.DictReader(io.StringIO(content)))
            self.assertEqual(rows[0]['Owner Analyst Email'], 'owner@example.test')
            self.assertEqual(rows[0]['Freshness Status'], 'unknown')
            self.assertEqual(rows[0]['Last Observed At'], '')
            response = await env['export_ipam_excel'](search='192.0.2.91', freshness_status='stale',
                        format='json', session_token='test')
            self.assertEqual(json.loads(b''.join([chunk async for chunk in response.body_iterator])), [])
            response = await env['export_ipam_excel'](search='192.0.2.91', freshness_status='unknown',
                        format='json', session_token='test')
            self.assertEqual(len(json.loads(b''.join([chunk async for chunk in response.body_iterator]))), 1)
            response = await env['export_ipam_excel'](search='192.0.2.91', missing_owner=True,
                        format='json', session_token='test')
            self.assertEqual(json.loads(b''.join([chunk async for chunk in response.body_iterator])), [])
            response = await env['export_ipam_excel'](search='192.0.2.91', missing_owner=False,
                        format='json', session_token='test')
            self.assertEqual(len(json.loads(b''.join([chunk async for chunk in response.body_iterator]))), 1)
            response = await env['export_ipam_excel'](search='192.0.2.99', missing_location=True,
                        format='json', session_token='test')
            self.assertEqual(len(json.loads(b''.join([chunk async for chunk in response.body_iterator]))), 1)
            response = await env['export_ipam_excel'](search='192.0.2.99', missing_location=False,
                        format='json', session_token='test')
            self.assertEqual(json.loads(b''.join([chunk async for chunk in response.body_iterator])), [])
            response = await env['export_ipam_excel'](search='192.0.2.91', network_location=None,
                        vlan=None, device_type=None, os_filter=None, format='json', session_token='test')
            exported_json = json.loads(b''.join([chunk async for chunk in response.body_iterator]))
            self.assertEqual(exported_json[0]['owner_analyst_id'], 2)
            self.db.get_all_device_interfaces = lambda **kwargs: [
                {'parent_entry_id': exported_json[0]['id'], 'parent_network': '192.0.2.91', 'interface_name': 'eth0'},
                {'parent_entry_id': item['id'], 'parent_network': '192.0.2.90', 'interface_name': 'other'}]
            response = await env['export_ipam_excel'](search='192.0.2.91', freshness_status='unknown',
                        format='xlsx', session_token='test')
            xlsx_filtered = b''.join([chunk async for chunk in response.body_iterator])
            import openpyxl
            filtered_book = openpyxl.load_workbook(io.BytesIO(xlsx_filtered), data_only=True)
            self.assertEqual(filtered_book['Device Interfaces'].max_row, 2)
            self.assertEqual(filtered_book['Device Interfaces'].cell(2, 1).value, '192.0.2.91')
            response = await env['export_ipam_excel'](search='192.0.2.91', network_location=None,
                        vlan=None, device_type=None, os_filter=None, format='xlsx', session_token='test')
            xlsx = b''.join([chunk async for chunk in response.body_iterator])
            sheet = openpyxl.load_workbook(io.BytesIO(xlsx), data_only=True).active
            headers = [cell.value for cell in sheet[1]]
            self.assertEqual(sheet.cell(2, headers.index('Owner Analyst Email') + 1).value,
                             'owner@example.test')
            self.assertEqual(sheet.cell(2, headers.index('Freshness Status') + 1).value, 'unknown')
            upload = UploadFile(filename='owners.xlsx', file=io.BytesIO(xlsx))
            result = await env['import_ipam_excel'](file=upload, network_location='Test',
                        dry_run=True, apply=False, mode='upsert', session_token='test')
            self.assertIsNone(result['preview'][0]['owner_error'])
            response = await env['get_ipam_entries'](limit=None, offset=0, search='192.0.2.90',
                        network_location=None, vlan=None, device_type=None, os_filter=None,
                        sort_by='network_location', sort_order='asc', missing_owner=True,
                        session_token='test', mission_id=None)
            self.assertEqual(json.loads(response.body)['entries'][0]['owner_analyst_id'], None)

        asyncio.run(run())


if __name__ == '__main__':
    unittest.main()
