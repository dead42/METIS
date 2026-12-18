"""Synthetic, opt-in tests; never connect without an explicit disposable DSN."""
import os
import pathlib
import sys
import tempfile
import unittest
import uuid
from unittest import mock

import psycopg2
from psycopg2 import sql
from psycopg2.extensions import parse_dsn

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from db_management import DatabaseManager, _protect_pending_ipam_history


DUMP = """
INSERT INTO analyst_profiles (id, first_name, last_name, email, is_active, is_admin)
 VALUES (101, 'Synthetic', 'Actor', 'actor@example.invalid', TRUE, TRUE);
INSERT INTO missions (id, name, visibility, owner_id, archived_at)
 VALUES (102, 'Synthetic mission', 'shared', 101, '2026-01-01'::timestamptz);
INSERT INTO ipam_entries (id, network, network_location, origin_mission_id, do_not_scan)
 VALUES (103, '192.0.2.9', 'synthetic', 102, TRUE);
INSERT INTO external_data_sources (id, name, source_type, enabled)
 VALUES (104, 'Synthetic source', 'elasticsearch', FALSE);
INSERT INTO ipam_workspace_scan_jobs (id, origin_mission_id, created_by, status, created_at)
 VALUES (105, 102, 101, 'completed', '2026-03-01 10:30:00+05:30'::timestamptz);
INSERT INTO ipam_workspace_scan_targets
 (id, job_id, origin_mission_id, ipam_entry_id, ip_address, ports, status, evidence)
 VALUES (106, 105, 102, 103, '192.0.2.8', '[443]'::jsonb, 'collected', '{"port":443}'::jsonb);
INSERT INTO ipam_workspace_passive_runs
 (id, origin_mission_id, source_id, collected_by, scope_entries, scope_networks, time_range, completeness)
 VALUES (107, 102, 104, 101, '[{"entry_id":103,"network":"192.0.2.0/24"}]'::jsonb,
         '["192.0.2.0/24"]'::jsonb, '7d', 'complete');
INSERT INTO ipam_workspace_passive_observations
 (id, run_id, origin_mission_id, source_id, ip_address, times_seen)
 VALUES (108, 107, 102, 104, '192.0.2.8', 3);
INSERT INTO audit_log (id, action, category, actor_id, details)
 VALUES (109, 'workspace_ipam_scan_created', 'ipam', 101,
         '{"entry_id":null,"mission_id":102,"job_id":105,"entry_ids":[103],"ports":[443]}'::jsonb);
INSERT INTO audit_log (id, action, category, actor_id, details)
 VALUES (110, 'workspace_ipam_scan_collected', 'ipam', 101,
         '{"entry_id":103,"mission_id":102,"job_id":105,"target_id":106}'::jsonb);
INSERT INTO audit_log (id, action, category, actor_id, details)
 VALUES (111, 'workspace_ipam_passive_collected', 'ipam', 101,
         '{"entry_id":null,"mission_id":102,"run_id":107,"source_id":104,"scope_entry_ids":[103]}'::jsonb);
"""


@unittest.skipUnless(os.getenv("IPAM_BACKUP_DISPOSABLE_DSN"),
                     "Requires explicit disposable PostgreSQL DSN")
class PendingIPAMBackupTests(unittest.TestCase):
    def setUp(self):
        config = parse_dsn(os.environ["IPAM_BACKUP_DISPOSABLE_DSN"])
        allowed = (config.get("dbname", "").startswith("metis_disposable_") or
                   (config.get("dbname") == "resource_scope_disposable" and config.get("port") == "1978"))
        if (config.get("host") not in ("localhost", "127.0.0.1") or not allowed
                or not config.get("port", "").isdigit()
                or set(config) & {"service", "hostaddr", "options"}):
            raise RuntimeError("Explicit local disposable database and port required")
        self.dsn = os.environ["IPAM_BACKUP_DISPOSABLE_DSN"]
        self.connect_original = psycopg2.connect
        self.conn = self.connect_original(self.dsn)
        self.cur = self.conn.cursor()
        self.schema = "ipam_backup_test_" + uuid.uuid4().hex
        self.addCleanup(self.cleanup_schema)
        self.cur.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(self.schema)))
        self.cur.execute(sql.SQL("SET search_path TO {}, pg_catalog").format(sql.Identifier(self.schema)))
        self.cur.execute("""
            CREATE TABLE analyst_profiles (
                id serial PRIMARY KEY, first_name text, last_name text, email text UNIQUE,
                is_active boolean, is_admin boolean, registration_status text,
                imported_from text, imported_at timestamp
            );
            CREATE TABLE missions (
                id serial PRIMARY KEY, name text, visibility text, owner_id integer,
                archived_at timestamptz
            );
            CREATE TABLE hunt_operations (id serial PRIMARY KEY, title text, origin_mission_id integer);
            CREATE TABLE investigations (id serial PRIMARY KEY, origin_mission_id integer);
            CREATE TABLE mission_members (id serial PRIMARY KEY, mission_id integer, analyst_id integer);
            CREATE TABLE mission_investigations (id serial PRIMARY KEY, mission_id integer, investigation_id integer);
            CREATE TABLE mission_hunts (id serial PRIMARY KEY, mission_id integer, hunt_id integer, is_workspace boolean);
            CREATE TABLE mission_assets (id serial PRIMARY KEY, mission_id integer, asset_id integer);
            CREATE TABLE mission_observations (id serial PRIMARY KEY, mission_id integer, asset_id integer, recorded_by integer);
            CREATE TABLE security_resources (id serial PRIMARY KEY, origin_mission_id integer);
            CREATE TABLE intel_requests (id serial PRIMARY KEY, origin_mission_id integer, investigation_id integer);
            CREATE TABLE board_channels (id serial PRIMARY KEY, origin_mission_id integer);
            CREATE TABLE board_threads (id serial PRIMARY KEY, origin_mission_id integer, channel_id integer);
            CREATE TABLE audit_log (id serial PRIMARY KEY, action text, category text, actor_id integer, details jsonb);
            CREATE TABLE ipam_entries (
                id serial PRIMARY KEY, network text, network_location text, origin_mission_id integer,
                do_not_scan boolean, owner_analyst_id integer, imported_from text, imported_at timestamp,
                UNIQUE (network, network_location, origin_mission_id)
            );
            CREATE TABLE external_data_sources (
                id serial PRIMARY KEY, name text, source_type text, enabled boolean
            );
            CREATE TABLE ipam_workspace_scan_jobs (
                id bigserial PRIMARY KEY, origin_mission_id integer NOT NULL,
                created_by integer NOT NULL, status text NOT NULL, created_at timestamptz,
                UNIQUE (id, origin_mission_id)
            );
            CREATE TABLE ipam_workspace_scan_targets (
                id bigserial PRIMARY KEY, job_id bigint NOT NULL, origin_mission_id integer NOT NULL,
                ipam_entry_id integer NOT NULL REFERENCES ipam_entries(id),
                ip_address text NOT NULL, ports jsonb NOT NULL, status text NOT NULL, evidence jsonb,
                FOREIGN KEY (job_id, origin_mission_id)
                    REFERENCES ipam_workspace_scan_jobs(id, origin_mission_id),
                UNIQUE (job_id, ipam_entry_id), UNIQUE (job_id, ip_address)
            );
            CREATE TABLE ipam_workspace_passive_runs (
                id bigserial PRIMARY KEY, origin_mission_id integer NOT NULL,
                source_id integer NOT NULL REFERENCES external_data_sources(id), collected_by integer NOT NULL,
                scope_entries jsonb NOT NULL, scope_networks jsonb NOT NULL,
                time_range text NOT NULL, completeness text NOT NULL,
                UNIQUE (id, origin_mission_id, source_id)
            );
            CREATE TABLE ipam_workspace_passive_observations (
                id bigserial PRIMARY KEY, run_id bigint NOT NULL, origin_mission_id integer NOT NULL,
                source_id integer NOT NULL, ip_address text NOT NULL, times_seen bigint NOT NULL CHECK (times_seen >= 0),
                FOREIGN KEY (run_id, origin_mission_id, source_id)
                    REFERENCES ipam_workspace_passive_runs(id, origin_mission_id, source_id),
                UNIQUE (run_id, ip_address)
            );
            CREATE FUNCTION deny_new_collection() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN RAISE EXCEPTION 'current collection policy rejects historical data'; END $$;
            CREATE TRIGGER synthetic_scan_policy BEFORE INSERT ON ipam_workspace_scan_jobs
                FOR EACH ROW EXECUTE FUNCTION deny_new_collection();
            CREATE TRIGGER synthetic_passive_policy BEFORE INSERT ON ipam_workspace_passive_runs
                FOR EACH ROW EXECUTE FUNCTION deny_new_collection();
            INSERT INTO analyst_profiles (first_name, last_name, email, is_active, is_admin)
                VALUES ('Local', 'Actor', 'local@example.invalid', TRUE, TRUE);
            INSERT INTO missions (name, visibility, owner_id) VALUES ('Local', 'shared', 1);
            INSERT INTO ipam_entries (network, network_location, origin_mission_id)
                VALUES ('198.51.100.1', 'local', 1);
            INSERT INTO external_data_sources (name, source_type, enabled)
                VALUES ('Local source', 'elasticsearch', TRUE);
        """)
        self.conn.commit()
        self.manager = DatabaseManager(dict(host='unused', port='0', database='unused', user='unused', password='unused'))

    def cleanup_schema(self):
        self.conn.rollback()
        with self.conn.cursor() as cur:
            cur.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(self.schema)))
        self.conn.commit()
        self.conn.close()

    def connect(self, **kwargs):
        return self.connect_original(self.dsn, options=f'-c search_path={self.schema} -c timezone=America/New_York')

    def restore(self, dump=DUMP):
        with tempfile.TemporaryDirectory() as backup_dir, \
             mock.patch.dict(os.environ, {'METIS_BACKUP_DIR': backup_dir}), \
             mock.patch('db_management.psycopg2.connect', side_effect=self.connect), \
             mock.patch.object(self.manager, 'export_database', return_value=(True, 'ok', b'-- synthetic backup')):
            return self.manager.import_database(dump.encode(), mode='replace')

    def merge_import(self, dump=DUMP, categories=None):
        with mock.patch('db_management.psycopg2.connect', side_effect=self.connect):
            return self.manager.import_database(dump.encode(), mode='merge',
                                                selected_categories=categories)

    def export(self, streaming=False):
        connect = lambda: self.connect_original(self.dsn, options=f'-c search_path={self.schema} -c timezone=UTC')

        class Cursor:
            def __init__(self, cursor):
                self.cursor = cursor

            def execute(self, query, params=None):
                if isinstance(query, str) and "WHERE schemaname = 'public'" in query:
                    query = query.replace("schemaname = 'public'", "schemaname = current_schema()")
                return self.cursor.execute(query, params)

            def __iter__(self):
                return iter(self.cursor)

            def __getattr__(self, name):
                return getattr(self.cursor, name)

        class Connection:
            def __init__(self):
                self.connection = connect()

            def cursor(self, *args, **kwargs):
                return Cursor(self.connection.cursor(*args, **kwargs))

            def __getattr__(self, name):
                return getattr(self.connection, name)

        with mock.patch('db_management.psycopg2.connect', side_effect=lambda **kwargs: Connection()):
            if streaming:
                return b''.join(self.manager.export_database_streaming()).decode()
            ok, message, content = self.manager.export_database()
            self.assertTrue(ok, message)
            return content.decode()

    def merge(self, dump=DUMP, selected=None):
        return self.manager._import_merge(
            dump, self.cur, self.conn, {'tables_processed': {}, 'errors': []},
            'synthetic', selected_tables=selected)

    def test_merge_remaps_all_history_and_preserves_old_snapshots(self):
        self.assertEqual(self.merge(), (11, 0, 0))
        self.cur.execute("""SELECT j.origin_mission_id, j.created_by, t.job_id,
                t.origin_mission_id, t.ipam_entry_id, t.ip_address, t.evidence
            FROM ipam_workspace_scan_jobs j JOIN ipam_workspace_scan_targets t ON t.job_id=j.id""")
        self.assertEqual(self.cur.fetchone(), (2, 2, 1, 2, 2, '192.0.2.8', {'port': 443}))
        self.cur.execute("""SELECT r.origin_mission_id, r.source_id, r.collected_by,
                r.scope_entries, r.scope_networks, o.run_id, o.origin_mission_id, o.source_id
            FROM ipam_workspace_passive_runs r JOIN ipam_workspace_passive_observations o ON o.run_id=r.id""")
        self.assertEqual(self.cur.fetchone(), (2, 2, 2,
            [{'entry_id': 2, 'network': '192.0.2.0/24'}], ['192.0.2.0/24'], 1, 2, 2))
        self.cur.execute("SELECT actor_id, details FROM audit_log ORDER BY id")
        audits = self.cur.fetchall()
        self.assertEqual([row[0] for row in audits], [2, 2, 2])
        self.assertEqual(audits[0][1]['entry_ids'], [2])
        self.assertEqual(audits[1][1]['entry_id'], 2)
        self.assertEqual(audits[1][1]['target_id'], 1)
        self.assertEqual(audits[2][1]['scope_entry_ids'], [2])
        self.assertEqual(audits[2][1]['source_id'], 2)
        self.cur.execute("SHOW session_replication_role")
        self.assertEqual(self.cur.fetchone()[0], 'origin')

    def test_selective_merge_requires_all_dependencies(self):
        with self.assertRaisesRegex(ValueError, 'external_data_sources'):
            self.merge(selected={'ipam_entries', 'missions', 'ipam_workspace_passive_runs'})
        self.cur.execute("SELECT count(*) FROM ipam_workspace_passive_runs")
        self.assertEqual(self.cur.fetchone()[0], 0)

    def test_selective_merge_with_dependencies_preserves_history(self):
        selected = {'missions', 'ipam_entries', 'external_data_sources', 'audit_log',
                    'ipam_workspace_scan_jobs', 'ipam_workspace_scan_targets',
                    'ipam_workspace_passive_runs', 'ipam_workspace_passive_observations'}
        self.assertEqual(self.merge(selected=selected), (11, 0, 0))
        self.cur.execute("SELECT scope_entries FROM ipam_workspace_passive_runs")
        self.assertEqual(self.cur.fetchone()[0][0]['entry_id'], 2)

    def test_api_selected_categories_include_history_and_rollback_on_missing_dependency(self):
        ok, _, _ = self.merge_import(categories=['ipam', 'missions'])
        self.assertFalse(ok)
        self.cur.execute("SELECT count(*) FROM ipam_workspace_passive_runs")
        self.assertEqual(self.cur.fetchone()[0], 0)
        self.conn.rollback()
        ok, message, _ = self.merge_import(categories=['ipam', 'missions', 'data_sources', 'resources'])
        self.assertTrue(ok, message)
        self.cur.execute("SELECT scope_entries FROM ipam_workspace_passive_runs")
        self.assertEqual(self.cur.fetchone()[0][0]['entry_id'], 2)

    def test_missing_and_ambiguous_backup_parents_fail(self):
        for bad in (
            DUMP.replace('"entry_id":103', '"entry_id":999'),
            DUMP.replace('108, 107, 102, 104', '108, 999, 102, 104'),
            DUMP.replace('105, 102, 101', '105, 102, 999'),
            DUMP + "INSERT INTO missions (id, name) VALUES (102, 'duplicate');",
            DUMP.replace('192.0.2.8\', 3', '203.0.113.8\', 3'),
            DUMP.replace('"target_id":106', '"target_id":999'),
            DUMP + """INSERT INTO ipam_entries
                (id, network, network_location, origin_mission_id)
                VALUES (999, '192.0.2.9', 'synthetic', 102);""",
            DUMP + """INSERT INTO analyst_profiles (id, email)
                VALUES (999, 'actor@example.invalid');""",
        ):
            with self.subTest(bad=bad[-120:]), self.assertRaises(ValueError):
                self.merge(bad)
        self.cur.execute("SELECT count(*) FROM ipam_workspace_scan_jobs")
        self.assertEqual(self.cur.fetchone()[0], 0)

    def test_ambiguous_target_inventory_is_not_reused(self):
        self.cur.execute("""SELECT conname FROM pg_constraint
            WHERE conrelid='ipam_entries'::regclass AND contype='u'""")
        name = self.cur.fetchone()[0]
        self.cur.execute(sql.SQL("ALTER TABLE ipam_entries DROP CONSTRAINT {}").format(sql.Identifier(name)))
        self.cur.execute("""INSERT INTO ipam_entries (network, network_location, origin_mission_id)
            VALUES ('198.51.100.1', 'local', 1)""")
        with self.assertRaisesRegex(ValueError, 'safely identify'):
            self.manager._check_merge_conflict(
                'ipam_entries', ['network', 'network_location', 'origin_mission_id'],
                ["'198.51.100.1'", "'local'", '102'], self.cur,
                id_maps={'missions': {102: 1}})

    def test_ambiguous_target_source_rolls_back_merge(self):
        ok, _, _ = self.merge_import(DUMP.replace('Synthetic source', 'Local source'))
        self.assertFalse(ok)
        self.cur.execute("SELECT name FROM missions")
        self.assertEqual(self.cur.fetchall(), [('Local',)])

    def test_restore_guard_prevents_old_backup_erasing_history(self):
        self.cur.execute("SET LOCAL session_replication_role = 'replica'")
        self.cur.execute("INSERT INTO ipam_workspace_scan_jobs (origin_mission_id, created_by, status) VALUES (1,1,'queued')")
        self.cur.execute("SET LOCAL session_replication_role = 'origin'")
        with self.assertRaisesRegex(ValueError, 'erase or detach'):
            _protect_pending_ipam_history(self.cur, {'missions'})
        _protect_pending_ipam_history(self.cur, {'missions', 'ipam_workspace_scan_jobs'})

    def test_restore_guard_protects_existing_workspace_audit(self):
        self.cur.execute("""INSERT INTO audit_log (action, category, actor_id, details)
            VALUES ('workspace_ipam_scan_created', 'ipam', 1, '{}'::jsonb)""")
        with self.assertRaisesRegex(ValueError, 'audit history'):
            _protect_pending_ipam_history(self.cur, {'audit_log'})

    def test_full_restore_preserves_unassigned_disabled_source_history(self):
        ok, message, details = self.restore()
        self.assertTrue(ok, message)
        self.assertEqual(details['total_failed'], 0)
        self.cur.execute("""SELECT r.origin_mission_id, r.source_id, r.collected_by,
                r.scope_entries, r.scope_networks, s.enabled, o.ip_address
            FROM ipam_workspace_passive_runs r
            JOIN external_data_sources s ON s.id=r.source_id
            JOIN ipam_workspace_passive_observations o ON o.run_id=r.id""")
        self.assertEqual(self.cur.fetchone(), (102, 104, 101,
            [{'entry_id': 103, 'network': '192.0.2.0/24'}],
            ['192.0.2.0/24'], False, '192.0.2.8'))

    def test_full_restore_rejects_missing_parent_without_changes(self):
        ok, _, _ = self.restore(DUMP.replace('"entry_id":103', '"entry_id":999'))
        self.assertFalse(ok)
        self.cur.execute("SELECT name FROM missions")
        self.assertEqual(self.cur.fetchall(), [('Local',)])

    def test_selective_replace_is_rejected_instead_of_ignoring_categories(self):
        for categories in ([], ['ipam'], ['ipam', 'missions', 'data_sources'],
                           ['ipam', 'missions', 'data_sources', 'analysts', 'resources']):
            with self.subTest(categories=categories):
                ok, message, _ = self.manager.import_database(
                    DUMP.encode(), mode='replace', selected_categories=categories)
                self.assertFalse(ok)
                self.assertIn('Selective replace', message)
        self.cur.execute("SELECT name FROM missions")
        self.assertEqual(self.cur.fetchall(), [('Local',)])

    def test_selective_replace_preserves_colliding_history_and_cross_category_references(self):
        # Source-local numeric IDs must not bind to unrelated target records.
        self.cur.execute("SET LOCAL session_replication_role = 'replica'")
        self.cur.execute("""
            INSERT INTO ipam_workspace_scan_jobs (id, origin_mission_id, created_by, status)
                VALUES (1, 1, 1, 'completed');
            INSERT INTO ipam_workspace_scan_targets
                (id, job_id, origin_mission_id, ipam_entry_id, ip_address, ports, status)
                VALUES (1, 1, 1, 1, '198.51.100.1', '[443]'::jsonb, 'collected');
            INSERT INTO ipam_workspace_passive_runs
                (id, origin_mission_id, source_id, collected_by, scope_entries,
                 scope_networks, time_range, completeness)
                VALUES (1, 1, 1, 1, '[{"entry_id":1,"network":"198.51.100.0/24"}]'::jsonb,
                        '["198.51.100.0/24"]'::jsonb, '7d', 'complete');
            INSERT INTO ipam_workspace_passive_observations
                (id, run_id, origin_mission_id, source_id, ip_address, times_seen)
                VALUES (1, 1, 1, 1, '198.51.100.1', 2);
            INSERT INTO audit_log (id, action, category, actor_id, details)
                VALUES (1, 'workspace_ipam_passive_collected', 'ipam', 1,
                        '{"mission_id":1,"run_id":1,"source_id":1,"scope_entry_ids":[1]}'::jsonb);
            INSERT INTO mission_assets (id, mission_id, asset_id) VALUES (1, 1, 1);
            INSERT INTO mission_observations (id, mission_id, asset_id, recorded_by)
                VALUES (1, 1, 1, 1);
        """)
        self.cur.execute("SET LOCAL session_replication_role = 'origin'")
        self.conn.commit()
        snapshot_sql = """SELECT
            (SELECT row_to_json(m) FROM missions m WHERE id=1),
            (SELECT row_to_json(e) FROM ipam_entries e WHERE id=1),
            (SELECT row_to_json(j) FROM ipam_workspace_scan_jobs j WHERE id=1),
            (SELECT row_to_json(t) FROM ipam_workspace_scan_targets t WHERE id=1),
            (SELECT row_to_json(r) FROM ipam_workspace_passive_runs r WHERE id=1),
            (SELECT row_to_json(o) FROM ipam_workspace_passive_observations o WHERE id=1),
            (SELECT row_to_json(a) FROM audit_log a WHERE id=1),
            (SELECT row_to_json(ma) FROM mission_assets ma WHERE id=1),
            (SELECT row_to_json(mo) FROM mission_observations mo WHERE id=1)"""
        self.cur.execute(snapshot_sql)
        before = self.cur.fetchone()
        colliding = DUMP
        for source_id in range(102, 109):
            colliding = colliding.replace(str(source_id), '1')
        ok, message, _ = self.manager.import_database(
            colliding.encode(), mode='replace',
            selected_categories=['ipam', 'missions', 'data_sources', 'analysts', 'resources'])
        self.assertFalse(ok)
        self.assertIn('Selective replace', message)
        self.cur.execute(snapshot_sql)
        self.assertEqual(self.cur.fetchone(), before)

    def test_failed_history_insert_rolls_back_replace_and_merge(self):
        bad = DUMP.replace("'192.0.2.8', 3", "'192.0.2.8', -1")
        for mode in ('replace', 'merge'):
            with self.subTest(mode=mode):
                result = self.restore(bad) if mode == 'replace' else self.merge_import(bad)
                self.assertFalse(result[0])
                self.cur.execute("SELECT name FROM missions")
                self.assertEqual(self.cur.fetchall(), [('Local',)])
                self.conn.rollback()

    def test_both_export_paths_roundtrip_history(self):
        self.merge()
        self.conn.commit()
        self.cur.execute("SELECT created_at FROM ipam_workspace_scan_jobs")
        original_time = self.cur.fetchone()[0]
        self.conn.rollback()
        for streaming in (False, True):
            with self.subTest(streaming=streaming):
                dump = self.export(streaming)
                self.assertIn('ipam_workspace_scan_targets', dump)
                self.assertIn('ipam_workspace_passive_observations', dump)
                self.assertIn('::timestamptz', dump)
                ok, message, details = self.restore(dump)
                self.assertTrue(ok, message)
                self.assertEqual(details['total_failed'], 0)
                self.cur.execute("SELECT scope_entries FROM ipam_workspace_passive_runs")
                self.assertEqual(self.cur.fetchone()[0][0]['entry_id'], 2)
                self.cur.execute("SELECT created_at FROM ipam_workspace_scan_jobs")
                self.assertEqual(self.cur.fetchone()[0], original_time)
                self.conn.rollback()


if __name__ == "__main__":
    unittest.main()
