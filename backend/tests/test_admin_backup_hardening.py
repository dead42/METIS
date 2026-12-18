"""Synthetic, database-free regressions for backup and audit hardening."""
import asyncio
import csv
import io
import os
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from backup_io import download_backup, read_import_backup, tls_verification
from database import DatabaseHandler
from db_management import DatabaseManager


CONFIG = dict(host='unused', port='5432', database='unused', user='unused', password='unused')
ACTOR = {'name': 'Synthetic Admin', 'email': 'admin@example.test'}


class BackupTests(unittest.TestCase):
    def setUp(self):
        self.manager = DatabaseManager(CONFIG)

    def test_file_preview_matches_parser_with_quotes_and_multiline(self):
        dump = (b"-- Exported: today\n-- Source-Instance: demo\n"
                b"/* comment ; */ INSERT INTO items VALUES (E'a\\';--x', 'one;two');\n"
                b"INSERT INTO items VALUES ('it''s ok'); SELECT setval('seq', 2, true);\n")
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / 'test.sql'
            path.write_bytes(dump)
            self.assertEqual(self.manager.preview_backup(dump), self.manager.preview_backup_file(str(path)))
            path.write_bytes(b'\xff')
            self.assertFalse(self.manager.preview_backup_file(str(path))['valid'])

    def test_replace_fails_closed_before_truncate(self):
        conn = MagicMock()
        conn.closed = False
        cursor = conn.cursor.return_value
        cursor.fetchone.return_value = (True,)
        with tempfile.TemporaryDirectory() as directory, \
             patch.dict(os.environ, {'METIS_BACKUP_DIR': directory}), \
             patch('psycopg2.connect', return_value=conn), \
             patch.object(self.manager, 'export_database', return_value=(False, 'disk error', None)):
            ok, msg, details = self.manager.import_database(b'-- test', mode='replace')
        self.assertFalse(ok)
        self.assertIn('backup failed', msg)
        self.assertEqual(details['pre_import_backup_error'], 'disk error')
        self.assertFalse(any('TRUNCATE' in str(c) for c in cursor.execute.call_args_list))
        conn.rollback.assert_called()

    def test_override_requires_explicit_boolean_and_actor(self):
        self.assertFalse(self.manager.import_database(b'', mode='replace', allow_missing_backup='true')[0])
        self.assertFalse(self.manager.import_database(b'', mode='replace', allow_missing_backup=True)[0])
        self.assertFalse(self.manager.import_database(b'', mode='replace', dry_run=True)[0])

    def test_backup_sequence_failure_is_not_reported_as_success(self):
        conn = MagicMock()
        conn.closed = False
        cursor = conn.cursor.return_value
        cursor.fetchall.side_effect = [[], [('seq', 'items', 'id')]]
        def execute(query, *args):
            if 'COALESCE' in str(query):
                raise RuntimeError('synthetic sequence error')
        cursor.execute.side_effect = execute
        with patch('psycopg2.connect', return_value=conn):
            ok, msg, data = self.manager.export_database()
        self.assertFalse(ok)
        self.assertIn('synthetic sequence error', msg)
        self.assertIsNone(data)
        conn.set_session.assert_called_once_with(isolation_level='REPEATABLE READ', readonly=True)
        conn.close.assert_called()

    def test_explicit_override_reaches_replace_after_backup_failure(self):
        conn = MagicMock()
        conn.closed = False
        conn.cursor.return_value.fetchone.return_value = (True,)
        with tempfile.TemporaryDirectory() as directory, \
             patch.dict(os.environ, {'METIS_BACKUP_DIR': directory}), \
             patch('psycopg2.connect', return_value=conn), \
             patch.object(self.manager, 'export_database', return_value=(False, 'synthetic', None)), \
             patch.object(self.manager, '_parse_sql_statements', side_effect=RuntimeError('past backup')) as parser:
            ok, msg, _ = self.manager.import_database(
                b'-- test', mode='replace', allow_missing_backup=True, audit_actor=ACTOR)
        self.assertFalse(ok)
        self.assertIn('past backup', msg)
        parser.assert_called_once()

    def test_merge_audit_failure_rolls_back_import(self):
        conn = MagicMock()
        conn.closed = False
        cursor = conn.cursor.return_value
        cursor.fetchone.return_value = (True,)

        def execute(query, *args):
            if 'INSERT INTO audit_log' in str(query):
                raise RuntimeError('synthetic audit failure')
        cursor.execute.side_effect = execute
        with patch('psycopg2.connect', return_value=conn), \
             patch.object(self.manager, '_import_merge', return_value=(1, 0, 0)):
            ok, msg, _ = self.manager.import_database(
                b'-- test', audit_actor=ACTOR,
                import_history={'source_url': 'https://example.test', 'export_hash': 'hash'})
        self.assertFalse(ok)
        self.assertIn('synthetic audit failure', msg)
        conn.rollback.assert_called()
        self.assertFalse(any('INSERT INTO import_history' in str(c) for c in cursor.execute.call_args_list))

    def test_merge_history_is_written_before_commit_and_failure_rolls_back(self):
        conn = MagicMock()
        conn.closed = False
        cursor = conn.cursor.return_value
        cursor.fetchone.return_value = (True,)
        def execute(query, *args):
            if 'INSERT INTO import_history' in str(query):
                raise RuntimeError('synthetic history failure')
        cursor.execute.side_effect = execute
        with patch('psycopg2.connect', return_value=conn), \
             patch.object(self.manager, '_import_merge', return_value=(1, 0, 0)):
            ok, msg, _ = self.manager.import_database(
                b'-- test', audit_actor=ACTOR,
                import_history={'source_url': 'https://example.test', 'export_hash': 'hash'})
        self.assertFalse(ok)
        self.assertIn('synthetic history failure', msg)
        calls = [str(c) for c in cursor.execute.call_args_list]
        self.assertTrue(any('INSERT INTO audit_log' in c for c in calls))
        self.assertTrue(any('INSERT INTO import_history' in c for c in calls))
        conn.rollback.assert_called()

    def test_tls_default_and_explicit_boolean(self):
        self.assertTrue(tls_verification({}))
        self.assertFalse(tls_verification({'verify_tls': False}))
        with self.assertRaises(ValueError):
            tls_verification({'verify_tls': 'false'})

    def test_stream_download_checks_actual_size_and_removes_partial(self):
        class Response:
            headers = {}
            async def aiter_bytes(self, chunk_size):
                yield b'123456'
                yield b'789012'
        with tempfile.TemporaryDirectory() as directory, \
             patch('backup_io.tempfile.tempdir', directory):
            with self.assertRaisesRegex(ValueError, 'maximum'):
                asyncio.run(download_backup(Response(), 10))
            self.assertEqual(os.listdir(directory), [])
            path, size, digest = asyncio.run(download_backup(Response(), 12))
            self.assertEqual(size, 12)
            self.assertEqual(pathlib.Path(path).read_bytes(), b'123456789012')
            self.assertEqual(len(digest), 64)
            self.assertEqual(read_import_backup(path, 12), b'123456789012')
            with self.assertRaises(ValueError):
                read_import_backup(path, 11)
            os.unlink(path)


class AuditAndSessionsTests(unittest.TestCase):
    def setUp(self):
        self.db = DatabaseHandler.__new__(DatabaseHandler)
        self.conn = MagicMock()
        self.db.get_connection = MagicMock(return_value=self.conn)
        self.db.return_connection = MagicMock()

    def test_read_errors_propagate(self):
        self.conn.cursor.side_effect = RuntimeError('synthetic database failure')
        for method in (self.db.get_audit_logs, self.db.get_audit_log_count,
                       self.db.get_audit_log_stats, self.db.get_import_history,
                       self.db.get_active_session_count):
            with self.subTest(method=method.__name__), self.assertRaises(RuntimeError):
                method()

    def test_best_effort_write_failure_is_logged_and_exposed_in_stats(self):
        cursor = self.conn.cursor.return_value
        cursor.execute.side_effect = RuntimeError('sensitive synthetic detail')
        with patch('database._audit_write_failure_count', 0), \
             patch('database._audit_write_last_failure_at', None), \
             self.assertLogs('database', level='ERROR') as logs:
            self.assertIsNone(self.db.add_audit_log('synthetic_action', 'system'))
            health = self.db.get_audit_write_health()
            self.assertEqual(health['status'], 'degraded')
            self.assertEqual(health['scope'], 'process')
            self.assertEqual(health['failure_count'], 1)
            self.assertIsNotNone(health['last_failure_at'])
            self.assertIn('synthetic_action', logs.output[0])
            self.assertNotIn('sensitive synthetic detail', logs.output[0])
            self.conn.rollback.assert_called_once()

            cursor.execute.side_effect = None
            cursor.fetchall.side_effect = [[], []]
            cursor.fetchone.side_effect = [{'count': 0}, {'total': 0}]
            self.assertEqual(self.db.get_audit_log_stats()['write_health'], health)

    def test_best_effort_write_stays_nonthrowing_if_rollback_fails(self):
        self.conn.cursor.side_effect = RuntimeError('write failure')
        self.conn.rollback.side_effect = RuntimeError('rollback failure')
        with patch('database._audit_write_failure_count', 0), \
             patch('database._audit_write_last_failure_at', None), \
             self.assertLogs('database', level='ERROR') as logs:
            self.assertIsNone(self.db.add_audit_log('synthetic_action', 'system'))
            self.assertEqual(self.db.get_audit_write_health()['failure_count'], 1)
            self.assertTrue(any('Rollback' in message for message in logs.output))
        self.db.return_connection.assert_called_once_with(self.conn)

    def test_best_effort_success_returns_id_without_erasing_failure_health(self):
        self.conn.cursor.return_value.fetchone.return_value = (42,)
        with patch('database._audit_write_failure_count', 1), \
             patch('database._audit_write_last_failure_at', 'earlier'):
            self.assertEqual(self.db.add_audit_log('synthetic_action', 'system'), 42)
            self.assertEqual(self.db.get_audit_write_health()['status'], 'degraded')
        self.conn.commit.assert_called_once()

    def test_audit_export_read_failure_propagates(self):
        self.conn.cursor.return_value.fetchmany.side_effect = RuntimeError('read failed')
        with self.assertRaisesRegex(RuntimeError, 'read failed'):
            self.db.export_audit_logs_csv(io.StringIO())
        self.conn.rollback.assert_called()

    def test_session_count_passes_configured_positional_limit(self):
        self.conn.cursor.return_value.fetchone.return_value = (3,)
        self.assertEqual(self.db.get_active_session_count(7), 3)
        query, params = self.conn.cursor.return_value.execute.call_args.args
        self.assertEqual(params, (7,))
        self.assertIn('inactivity_timeout', query)
        self.assertIn("TIME ZONE 'UTC'", query)

    def test_audit_export_fetches_all_batches_and_escapes_cells(self):
        cursor = self.conn.cursor.return_value
        row = dict(created_at='now', action='=attack', category='system',
                   actor_name='Test', actor_email='test@example.test',
                   target_name='x,y', details={'a': 1})
        cursor.fetchmany.side_effect = [[row] * 1000, [row], []]
        out = io.StringIO()
        self.assertEqual(self.db.export_audit_logs_csv(out), 1001)
        records = list(csv.reader(io.StringIO(out.getvalue())))
        self.assertEqual(len(records), 1002)
        self.assertEqual(records[1][1], "'=attack")
        self.assertEqual(records[1][5], 'x,y')
        self.conn.rollback.assert_called()


if __name__ == '__main__':
    unittest.main()
