"""Opt-in synthetic tests; never connects without a disposable local DSN."""

import os
import pathlib
import sys
import tempfile
import unittest
import uuid
from unittest import mock

import psycopg2
from psycopg2 import sql

BACKEND = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND))
from db_management import (
    DatabaseManager, FK_REMAP_CONFIG, IMPORT_CATEGORIES, TABLE_DEPENDENCY_ORDER,
    _validate_restored_hunt_sources, validate_export_config,
)

DUMP = """
INSERT INTO analyst_profiles (id, first_name, last_name, email, is_active, is_admin)
 VALUES (101, 'Synthetic', 'Owner', 'source@example.invalid', TRUE, TRUE);
INSERT INTO missions (id, name, visibility, owner_id) VALUES (103, 'source mission', 'shared', 101);
INSERT INTO hunt_operations (id, title, created_by) VALUES (102, 'source hunt', 101);
INSERT INTO mission_hunts (id, mission_id, hunt_id, is_workspace) VALUES (104, 103, 102, TRUE);
INSERT INTO external_data_sources (id, name, source_type, enabled, connection_config)
 VALUES (105, 'source fixture', 'elasticsearch', FALSE, '{"password":"synthetic"}'::jsonb);
INSERT INTO hunt_workspace_data_sources (workspace_link_id, source_id) VALUES (104, 105);
"""

HISTORY_DUMP = DUMP + """
INSERT INTO investigations (id, origin_mission_id) VALUES (106, NULL);
INSERT INTO mission_investigations (id, mission_id, investigation_id) VALUES (107, 103, 106);
INSERT INTO ai_workspace_chat_messages
 (id, mission_id, investigation_id, analyst_id, role, content, tool_calls, created_at)
 VALUES (108, 103, 106, 101, 'assistant', 'synthetic', '{"id":106}'::jsonb, '2026-01-01 00:00:00');
"""


class ConfigTests(unittest.TestCase):
    def test_dependency_and_schema_configuration(self):
        order = TABLE_DEPENDENCY_ORDER
        self.assertLess(order.index('mission_hunts'), order.index('hunt_workspace_data_sources'))
        self.assertLess(order.index('external_data_sources'), order.index('hunt_workspace_data_sources'))
        self.assertEqual(FK_REMAP_CONFIG['hunt_workspace_data_sources'], {
            'workspace_link_id': 'mission_hunts', 'source_id': 'external_data_sources'})
        self.assertIn('hunt_workspace_data_sources', IMPORT_CATEGORIES['missions']['tables'])
        self.assertIn('external_data_sources', IMPORT_CATEGORIES['data_sources']['tables'])
        self.assertEqual(validate_export_config(), [])
        self.assertTrue((BACKEND / 'migrations/0033_hunt_workspace_data_sources.sql').exists())

    def test_backup_preflight_rejects_bad_or_missing_references(self):
        manager = DatabaseManager({})

        def parsed(dump):
            result = {}
            for stmt in manager._parse_sql_statements(dump):
                table, columns, values = manager._parse_insert_parts(stmt)
                result.setdefault(table, []).append((columns, values))
            return result

        self.assertEqual(manager._validate_hunt_source_backup(parsed(DUMP)), ({105}, {102}))
        for dump in (
            DUMP.replace('104, 105', '104, 999'),
            DUMP.replace('104, 103, 102, TRUE', '104, 103, 102, FALSE'),
            DUMP.replace("'source mission', 'shared'", "'source mission', 'restricted'"),
            DUMP.replace('104, 103, 102, TRUE', '104, 103, 999, TRUE'),
            DUMP + 'INSERT INTO hunt_workspace_data_sources (workspace_link_id, source_id) VALUES (104, 105);',
        ):
            with self.subTest(dump=dump[-100:]), self.assertRaises(ValueError):
                manager._validate_hunt_source_backup(parsed(dump))

    def test_workspace_history_preflight_and_migration(self):
        from schema_migrations import discover_migrations
        manager = DatabaseManager({})

        def parsed(dump):
            result = {}
            for stmt in manager._parse_sql_statements(dump):
                table, columns, values = manager._parse_insert_parts(stmt)
                result.setdefault(table, []).append((columns, values))
            return result

        self.assertEqual(manager._validate_workspace_ai_history_backup(parsed(HISTORY_DUMP)), {102})
        self.assertIn('ai_workspace_chat_messages', IMPORT_CATEGORIES['missions']['tables'])
        self.assertLess(TABLE_DEPENDENCY_ORDER.index('mission_hunts'),
                        TABLE_DEPENDENCY_ORDER.index('ai_workspace_chat_messages'))
        self.assertEqual(FK_REMAP_CONFIG['ai_workspace_chat_messages'], {
            'mission_id': 'missions', 'investigation_id': 'investigations',
            'analyst_id': 'analyst_profiles'})
        self.assertTrue((BACKEND / 'migrations/0036_workspace_ai_history.sql').exists())
        self.assertIn(36, [m.version for m in discover_migrations()])
        for bad in (
            HISTORY_DUMP.replace("108, 103, 106, 101", "108, 999, 106, 101"),
            HISTORY_DUMP.replace("108, 103, 106, 101", "108, 103, 999, 101"),
            HISTORY_DUMP.replace("108, 103, 106, 101", "108, 103, 106, 999"),
            HISTORY_DUMP.replace("104, 103, 102, TRUE", "104, 103, 102, FALSE"),
            HISTORY_DUMP.replace("'source mission', 'shared'", "'source mission', 'restricted'"),
            HISTORY_DUMP + HISTORY_DUMP[HISTORY_DUMP.index('INSERT INTO ai_workspace_chat_messages'):],
        ):
            with self.subTest(bad=bad[-100:]), self.assertRaises(ValueError):
                manager._validate_workspace_ai_history_backup(parsed(bad))

    def test_selective_merge_fails_before_writes_when_sources_not_selected(self):
        cursor = mock.Mock()
        with self.assertRaisesRegex(ValueError, 'external_data_sources'):
            DatabaseManager({})._import_merge(
                DUMP, cursor, mock.Mock(), {'tables_processed': {}, 'errors': []}, 'fixture',
                selected_tables={'missions', 'hunt_operations', 'mission_hunts',
                                 'hunt_workspace_data_sources'})
        cursor.execute.assert_not_called()

    def test_streaming_export_uses_consistent_snapshot(self):
        manager = DatabaseManager(dict(host='unused', port='0', database='unused', user='unused', password='unused'))
        conn = mock.MagicMock()
        conn.closed = False
        conn.cursor.return_value.fetchall.side_effect = [[], []]
        with mock.patch('db_management.psycopg2.connect', return_value=conn):
            b''.join(manager.export_database_streaming())
        conn.set_session.assert_called_once_with(isolation_level='REPEATABLE READ', readonly=True)
        conn.close.assert_called_once()

    def test_merge_remaps_composite_key_without_returning_id(self):
        manager = DatabaseManager({})

        class FakeCursor:
            def __init__(self):
                self.statement = ''
                self.assignment = ''

            def execute(self, statement, params=None):
                self.statement = str(statement)
                if self.statement.startswith('INSERT INTO "hunt_workspace_data_sources"'):
                    self.assignment = self.statement

            def fetchone(self):
                if "to_regclass('hunt_workspace_data_sources')" in self.statement:
                    return ('hunt_workspace_data_sources',)
                for table, new_id in (('analyst_profiles', 11), ('missions', 12),
                                      ('hunt_operations', 13), ('mission_hunts', 14),
                                      ('external_data_sources', 15)):
                    if self.statement.startswith(f'INSERT INTO "{table}"'):
                        return (new_id,)
                return None

            def fetchall(self):
                return []

        cursor = FakeCursor()
        with mock.patch.object(manager, '_check_merge_conflict', return_value=(False, None)):
            result = manager._import_merge(
                DUMP, cursor, mock.Mock(), {'tables_processed': {}, 'errors': []}, 'fixture')
        self.assertEqual(result, (6, 0, 0))
        self.assertIn('VALUES (14, 15)', cursor.assignment)
        self.assertNotIn('RETURNING', cursor.assignment)


@unittest.skipUnless(os.getenv('HUNT_SOURCE_DISPOSABLE_DSN'), 'Requires disposable PostgreSQL DSN')
class BackupPostgresTests(unittest.TestCase):
    def setUp(self):
        self.dsn = os.environ['HUNT_SOURCE_DISPOSABLE_DSN']
        config = psycopg2.extensions.parse_dsn(self.dsn)
        allowed_name = config.get('dbname', '').startswith('metis_disposable_')
        allowed_named_fixture = (config.get('dbname') == 'resource_scope_disposable'
                                 and config.get('port') == '1978')
        if config.get('host') not in ('127.0.0.1', 'localhost') or not (allowed_name or allowed_named_fixture):
            raise RuntimeError('An explicitly named local disposable database is required')
        self.original_connect = psycopg2.connect
        self.schema = 'source_backup_' + uuid.uuid4().hex
        self.root = self.original_connect(self.dsn)
        self.addCleanup(self.cleanup_schema)
        with self.root, self.root.cursor() as cur:
            cur.execute(sql.SQL('CREATE SCHEMA {}').format(sql.Identifier(self.schema)))
            cur.execute(sql.SQL('SET search_path TO {}').format(sql.Identifier(self.schema)))
            cur.execute("""
                CREATE TABLE analyst_profiles (
                    id SERIAL PRIMARY KEY, first_name TEXT, last_name TEXT, email TEXT UNIQUE,
                    is_active BOOLEAN, is_admin BOOLEAN, registration_status TEXT,
                    imported_from TEXT, imported_at TIMESTAMP
                );
                CREATE TABLE missions (
                    id SERIAL PRIMARY KEY, name TEXT, visibility TEXT, owner_id INTEGER REFERENCES analyst_profiles(id)
                );
                CREATE TABLE hunt_operations (
                    id SERIAL PRIMARY KEY, title TEXT, created_by INTEGER REFERENCES analyst_profiles(id),
                    origin_mission_id INTEGER REFERENCES missions(id), imported_from TEXT, imported_at TIMESTAMP
                );
                CREATE TABLE external_data_sources (
                    id SERIAL PRIMARY KEY, name TEXT NOT NULL, source_type TEXT NOT NULL,
                    enabled BOOLEAN, connection_config JSONB
                );
                CREATE TABLE investigations (
                    id SERIAL PRIMARY KEY, origin_mission_id INTEGER REFERENCES missions(id)
                );
                CREATE TABLE ipam_entries (
                    id SERIAL PRIMARY KEY, owner_analyst_id INTEGER REFERENCES analyst_profiles(id),
                    origin_mission_id INTEGER REFERENCES missions(id)
                );
                CREATE TABLE mission_members (
                    id SERIAL PRIMARY KEY, mission_id INTEGER REFERENCES missions(id),
                    analyst_id INTEGER REFERENCES analyst_profiles(id)
                );
                CREATE TABLE mission_investigations (
                    id SERIAL PRIMARY KEY, mission_id INTEGER REFERENCES missions(id),
                    investigation_id INTEGER REFERENCES investigations(id)
                );
                CREATE TABLE mission_hunts (
                    id SERIAL PRIMARY KEY, mission_id INTEGER REFERENCES missions(id),
                    hunt_id INTEGER REFERENCES hunt_operations(id), is_workspace BOOLEAN NOT NULL DEFAULT FALSE
                );
                CREATE UNIQUE INDEX uq_test_workspace_hunt ON mission_hunts (hunt_id) WHERE is_workspace;
                CREATE UNIQUE INDEX uq_test_workspace_mission ON mission_hunts (mission_id) WHERE is_workspace;
                CREATE TABLE mission_assets (
                    id SERIAL PRIMARY KEY, mission_id INTEGER REFERENCES missions(id),
                    asset_id INTEGER REFERENCES ipam_entries(id)
                );
                CREATE TABLE mission_observations (
                    id SERIAL PRIMARY KEY, mission_id INTEGER REFERENCES missions(id),
                    asset_id INTEGER REFERENCES ipam_entries(id), recorded_by INTEGER REFERENCES analyst_profiles(id)
                );
                CREATE TABLE security_resources (id SERIAL PRIMARY KEY, origin_mission_id INTEGER REFERENCES missions(id));
                CREATE TABLE intel_requests (
                    id SERIAL PRIMARY KEY, origin_mission_id INTEGER REFERENCES missions(id),
                    investigation_id INTEGER REFERENCES investigations(id)
                );
                CREATE TABLE board_channels (id SERIAL PRIMARY KEY, origin_mission_id INTEGER REFERENCES missions(id));
                CREATE TABLE board_threads (
                    id SERIAL PRIMARY KEY, origin_mission_id INTEGER REFERENCES missions(id),
                    channel_id INTEGER REFERENCES board_channels(id)
                );
            """)
            cur.execute((BACKEND / 'migrations/0033_hunt_workspace_data_sources.sql').read_text())
            cur.execute("""
                INSERT INTO analyst_profiles (first_name, last_name, email, is_active, is_admin)
                    VALUES ('Local', 'Owner', 'local@example.invalid', TRUE, TRUE);
                INSERT INTO missions (name, visibility, owner_id) VALUES ('local mission', 'shared', 1);
                INSERT INTO hunt_operations (title, created_by) VALUES ('local hunt', 1);
                INSERT INTO mission_hunts (mission_id, hunt_id, is_workspace) VALUES (1, 1, TRUE);
                INSERT INTO external_data_sources (name, source_type, enabled, connection_config)
                    VALUES ('local fixture', 'elasticsearch', TRUE, '{"password":"local-synthetic"}');
                INSERT INTO hunt_workspace_data_sources VALUES (1, 1);
            """)
        self.manager = DatabaseManager(dict(host='unused', port='0', database='unused', user='unused', password='unused'))

    def connect(self, **kwargs):
        return self.original_connect(self.dsn, options=f'-c search_path={self.schema}')

    def cleanup_schema(self):
        with self.root, self.root.cursor() as cur:
            cur.execute(sql.SQL('DROP SCHEMA IF EXISTS {} CASCADE').format(sql.Identifier(self.schema)))
        self.root.close()

    def run_import(self, dump=DUMP, **kwargs):
        with tempfile.TemporaryDirectory() as backup_dir, \
             mock.patch.dict(os.environ, {'METIS_BACKUP_DIR': backup_dir}), \
             mock.patch('db_management.psycopg2.connect', side_effect=self.connect), \
             mock.patch.object(self.manager, 'export_database', return_value=(True, 'ok', b'-- synthetic backup')):
            return self.manager.import_database(dump.encode(), **kwargs)

    def assignments(self):
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("""SELECT mh.mission_id, mh.hunt_id, s.workspace_link_id, s.source_id,
                                  d.name, d.enabled
                           FROM hunt_workspace_data_sources s
                           JOIN mission_hunts mh ON mh.id = s.workspace_link_id
                           JOIN external_data_sources d ON d.id = s.source_id
                           ORDER BY s.workspace_link_id""")
            return cur.fetchall()

    def install_workspace_history(self):
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute((BACKEND / 'migrations/0036_workspace_ai_history.sql').read_text())
            cur.execute("""ALTER TABLE investigations ADD COLUMN locked_for_editing boolean;
                ALTER TABLE investigations ADD COLUMN locked_for_deletion boolean;
                ALTER TABLE investigations ADD COLUMN imported_from text;
                ALTER TABLE investigations ADD COLUMN imported_at timestamp;
                INSERT INTO investigations (origin_mission_id) VALUES (NULL);
            """)

    def test_workspace_history_merge_remaps_all_parents_and_discards_opaque_tool_ids(self):
        self.install_workspace_history()
        ok, message, _ = self.run_import(HISTORY_DUMP, mode='merge',
                                         selected_categories=['missions', 'hunt_ops', 'data_sources',
                                                              'investigations'])
        self.assertTrue(ok, message)
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("""SELECT mission_id, investigation_id, analyst_id, content, tool_calls
                           FROM ai_workspace_chat_messages""")
            self.assertEqual(cur.fetchall(), [(2, 2, 2, 'synthetic', None)])
            cur.execute("SELECT mission_id, investigation_id FROM mission_investigations")
            self.assertEqual(cur.fetchall(), [(2, 2)])

    def test_workspace_history_selective_and_replace_fail_closed(self):
        self.install_workspace_history()
        ok, _, _ = self.run_import(HISTORY_DUMP, mode='merge',
                                   selected_categories=['missions', 'hunt_ops', 'data_sources'])
        self.assertFalse(ok)
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("""INSERT INTO ai_workspace_chat_messages
                           (mission_id, investigation_id, analyst_id, role, content)
                           VALUES (1, 1, 1, 'user', 'local synthetic')""")
        for dump in (DUMP, HISTORY_DUMP.replace("108, 103, 106, 101", "108, 103, 999, 101")):
            ok, _, _ = self.run_import(dump, mode='replace')
            self.assertFalse(ok)
            with self.connect() as conn, conn.cursor() as cur:
                cur.execute("SELECT content FROM ai_workspace_chat_messages")
                self.assertEqual(cur.fetchall(), [('local synthetic',)])

    def test_selective_merge_remaps_both_ids_and_preserves_existing_sources(self):
        ok, message, _ = self.run_import(mode='merge',
                                        selected_categories=['missions', 'hunt_ops', 'data_sources'])
        self.assertTrue(ok, message)
        rows = self.assignments()
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0], (1, 1, 1, 1, 'local fixture', True))
        self.assertEqual(rows[1], (2, 2, 2, 2, 'source fixture', False))

    def test_merge_advances_instance_local_policy_revision(self):
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT last_value FROM hunt_source_policy_revision_seq")
            before = cur.fetchone()[0]
        ok, message, _ = self.run_import(DUMP, mode='merge')
        self.assertTrue(ok, message)
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT last_value FROM hunt_source_policy_revision_seq")
            self.assertGreater(cur.fetchone()[0], before)

    def test_replace_same_policy_advances_revision_with_replica_triggers(self):
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT last_value FROM hunt_source_policy_revision_seq")
            prior_revision = cur.fetchone()[0]
        dump = """
INSERT INTO analyst_profiles (id, first_name, last_name, email, is_active, is_admin)
 VALUES (1, 'Local', 'Owner', 'local@example.invalid', TRUE, TRUE);
INSERT INTO missions (id, name, visibility, owner_id) VALUES (1, 'local mission', 'shared', 1);
INSERT INTO hunt_operations (id, title, created_by) VALUES (1, 'local hunt', 1);
INSERT INTO mission_hunts (id, mission_id, hunt_id, is_workspace) VALUES (1, 1, 1, TRUE);
INSERT INTO external_data_sources (id, name, source_type, enabled, connection_config)
 VALUES (1, 'local fixture', 'elasticsearch', TRUE, '{"password":"local-synthetic"}'::jsonb);
INSERT INTO hunt_workspace_data_sources (workspace_link_id, source_id) VALUES (1, 1);
"""
        ok, message, _ = self.run_import(dump, mode='replace')
        self.assertTrue(ok, message)
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT last_value FROM hunt_source_policy_revision_seq")
            current_revision = cur.fetchone()[0]
            cur.execute("SELECT source_id FROM hunt_workspace_data_sources WHERE workspace_link_id = 1")
            self.assertEqual(cur.fetchone()[0], 1)
        self.assertGreater(current_revision, prior_revision)

    def test_selective_missing_dependencies_and_missing_parents_fail_without_changes(self):
        cases = [
            (DUMP, ['missions', 'hunt_ops']),
            (DUMP.replace("INSERT INTO external_data_sources (id, name, source_type, enabled, connection_config)\n"
                          " VALUES (105, 'source fixture', 'elasticsearch', FALSE, '{\"password\":\"synthetic\"}'::jsonb);", ''),
             ['missions', 'hunt_ops', 'data_sources']),
            (DUMP.replace("104, 103, 102, TRUE", "104, 103, 102, FALSE"),
             ['missions', 'hunt_ops', 'data_sources']),
            (DUMP.replace("'source mission', 'shared'", "'source mission', 'restricted'"),
             ['missions', 'hunt_ops', 'data_sources']),
            (DUMP + "INSERT INTO hunt_workspace_data_sources (workspace_link_id, source_id) VALUES (104, 105);",
             ['missions', 'hunt_ops', 'data_sources']),
        ]
        for dump, categories in cases:
            with self.subTest(dump=dump[-80:], categories=categories):
                ok, _, _ = self.run_import(dump, mode='merge', selected_categories=categories)
                self.assertFalse(ok)
                self.assertEqual(self.assignments(), [(1, 1, 1, 1, 'local fixture', True)])

    def test_ambiguous_source_name_is_not_reused(self):
        dump = DUMP.replace('source fixture', 'local fixture')
        ok, _, _ = self.run_import(dump, mode='merge')
        self.assertFalse(ok)
        self.assertEqual(self.assignments(), [(1, 1, 1, 1, 'local fixture', True)])

    def test_ambiguous_hunt_title_is_not_reused(self):
        dump = DUMP.replace('source hunt', 'local hunt')
        ok, _, _ = self.run_import(dump, mode='merge')
        self.assertFalse(ok)
        self.assertEqual(self.assignments(), [(1, 1, 1, 1, 'local fixture', True)])

    def test_replace_restores_composite_assignment(self):
        ok, message, details = self.run_import(mode='replace')
        self.assertTrue(ok, message)
        self.assertEqual(details['errors'], [])
        self.assertEqual(self.assignments(), [(103, 102, 104, 105, 'source fixture', False)])

    def test_replace_rejects_missing_assignment_and_missing_parent(self):
        without_assignment = DUMP.replace(
            'INSERT INTO hunt_workspace_data_sources (workspace_link_id, source_id) VALUES (104, 105);', '')
        for dump in (without_assignment, DUMP.replace('104, 105', '104, 999')):
            with self.subTest(dump=dump[-80:]):
                ok, _, _ = self.run_import(dump, mode='replace')
                self.assertFalse(ok)
                self.assertEqual(self.assignments(), [(1, 1, 1, 1, 'local fixture', True)])

    def test_bad_source_restore_does_not_expose_credential_row(self):
        dump = DUMP.replace("'source fixture', 'elasticsearch'", "NULL, 'elasticsearch'")
        ok, message, details = self.run_import(dump, mode='replace')
        self.assertFalse(ok)
        self.assertNotIn('synthetic', message)
        self.assertNotIn('password', repr(details))
        self.assertEqual(self.assignments(), [(1, 1, 1, 1, 'local fixture', True)])

    def test_replace_trigger_bypass_validation_and_missing_schema(self):
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("SET LOCAL session_replication_role = 'replica'")
            cur.execute('UPDATE hunt_workspace_data_sources SET source_id = 999')
            with self.assertRaises(ValueError):
                _validate_restored_hunt_sources(cur)
            conn.rollback()
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute('DROP TABLE hunt_workspace_data_sources CASCADE')
        for mode in ('merge', 'replace'):
            ok, _, _ = self.run_import(mode=mode)
            self.assertFalse(ok)

    def test_streaming_export_keeps_assignments_and_parents_in_one_snapshot(self):
        # Production exports enumerate public; this wrapper only redirects that
        # discovery query to this test's isolated schema.
        original_connect = self.connect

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
                self.connection = original_connect()

            def cursor(self, *args, **kwargs):
                return Cursor(self.connection.cursor(*args, **kwargs))

            def __getattr__(self, name):
                return getattr(self.connection, name)

        with mock.patch('db_management.psycopg2.connect', side_effect=lambda **kwargs: Connection()):
            stream = self.manager.export_database_streaming()
            header = next(stream)
            with original_connect() as conn, conn.cursor() as cur:
                cur.execute("UPDATE external_data_sources SET enabled = FALSE WHERE id = 1")
                cur.execute("DELETE FROM hunt_workspace_data_sources WHERE workspace_link_id = 1")
            data = header + b''.join(stream)
        rows = {}
        for stmt in self.manager._parse_sql_statements(data.decode()):
            if stmt.lstrip().upper().startswith('INSERT'):
                table, cols, vals = self.manager._parse_insert_parts(stmt)
                rows.setdefault(table, []).append(dict(zip(cols, vals)))
        self.assertEqual(rows['external_data_sources'][0]['enabled'], 'TRUE')
        self.assertEqual(rows['hunt_workspace_data_sources'][0]['source_id'], '1')
        ok, message, details = self.run_import(data.decode(), mode='replace')
        self.assertTrue(ok, message)
        self.assertEqual(details['errors'], [])
        self.assertEqual(self.assignments(), [(1, 1, 1, 1, 'local fixture', True)])


if __name__ == '__main__':
    unittest.main()
