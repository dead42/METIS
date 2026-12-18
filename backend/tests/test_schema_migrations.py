"""Versioned migrations run once, in order, on top of the baseline schema."""

import pathlib
import sys
import tempfile
import unittest
import uuid

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import schema_migrations
from database import DatabaseHandler


class MigrationDiscoveryTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.directory = pathlib.Path(self._tmp.name)

    def _write(self, name, sql="SELECT 1;"):
        (self.directory / name).write_text(sql, encoding="utf-8")

    def test_orders_by_version_and_reports_the_latest(self):
        self._write("0009_later.sql")
        self._write("0007_first_change.sql")

        migrations = schema_migrations.discover_migrations(self.directory)

        self.assertEqual([m.version for m in migrations], [7, 9])
        self.assertEqual(migrations[0].description, "first change")
        self.assertEqual(schema_migrations.latest_version(self.directory), 9)

    def test_no_migrations_means_the_baseline_version(self):
        self.assertEqual(
            schema_migrations.latest_version(self.directory), schema_migrations.BASELINE_VERSION
        )

    def test_rejects_ambiguous_files(self):
        for names in (["7_unpadded.sql"], ["0006_inside_baseline.sql"], ["0007_a.sql", "0007_b.sql"]):
            with self.subTest(names=names):
                for stale in self.directory.glob("*.sql"):
                    stale.unlink()
                for name in names:
                    self._write(name)
                with self.assertRaises(ValueError):
                    schema_migrations.discover_migrations(self.directory)


class MigrationApplyTests(unittest.TestCase):
    """Runs against the real database inside a transaction that is rolled back."""

    @classmethod
    def setUpClass(cls):
        cls.db = DatabaseHandler(min_connections=1, max_connections=2)

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.directory = pathlib.Path(self._tmp.name)
        self.table = f"migration_probe_{uuid.uuid4().hex[:8]}"
        (self.directory / "9001_create_probe.sql").write_text(
            f"CREATE TABLE {self.table} (id INTEGER PRIMARY KEY);\n"
            f"INSERT INTO {self.table} VALUES (1);",
            encoding="utf-8",
        )
        self.conn = self.db.get_connection()
        self.addCleanup(self._release)
        self.cursor = self.conn.cursor()

    def _release(self):
        self.conn.rollback()
        self.db.return_connection(self.conn)

    def test_applies_each_migration_exactly_once_and_records_it(self):
        first = schema_migrations.apply_pending_migrations(self.cursor, self.directory)
        second = schema_migrations.apply_pending_migrations(self.cursor, self.directory)

        self.assertEqual(first, [9001])
        self.assertEqual(second, [])
        self.cursor.execute(f"SELECT COUNT(*) FROM {self.table}")
        self.assertEqual(self.cursor.fetchone()[0], 1)
        self.cursor.execute("SELECT description FROM schema_migrations WHERE version = 9001")
        self.assertEqual(self.cursor.fetchone()[0], "create probe")

    def test_failed_migration_is_not_recorded(self):
        (self.directory / "9002_broken.sql").write_text("SELECT * FROM no_such_table;", encoding="utf-8")

        with self.assertRaises(Exception):
            schema_migrations.apply_pending_migrations(self.cursor, self.directory)
        self.conn.rollback()

        self.cursor.execute("SELECT COUNT(*) FROM schema_migrations WHERE version >= 9001")
        self.assertEqual(self.cursor.fetchone()[0], 0)


class ExportConfigTests(unittest.TestCase):
    def test_every_live_table_is_either_imported_or_deliberately_skipped(self):
        from db_management import validate_export_config

        db = DatabaseHandler(min_connections=1, max_connections=2)
        conn = db.get_connection()
        try:
            warnings = validate_export_config(conn)
        finally:
            conn.rollback()
            db.return_connection(conn)

        self.assertEqual(warnings, [])

    def test_merge_preserves_local_integration_schedule(self):
        from db_management import DatabaseManager

        db = DatabaseHandler(min_connections=1, max_connections=2)
        conn = db.get_connection()
        try:
            with conn.cursor() as cursor:
                cursor.execute("""CREATE TEMP TABLE integration_health_schedule
                                  (id INTEGER PRIMARY KEY, enabled BOOLEAN, status TEXT)""")
                cursor.execute("SET LOCAL search_path TO pg_temp")
                cursor.execute("INSERT INTO integration_health_schedule VALUES (1, TRUE, 'running')")
                manager = DatabaseManager(db.get_db_config())
                counts = manager._import_merge(
                    "INSERT INTO integration_health_schedule (id, enabled, status) "
                    "VALUES (1, FALSE, 'idle');", cursor, conn, {}, "synthetic")
                cursor.execute("SELECT id, enabled, status FROM integration_health_schedule")
                self.assertEqual(cursor.fetchall(), [(1, True, "running")])
                self.assertEqual(counts, (0, 0, 0))
        finally:
            conn.rollback()
            db.return_connection(conn)
            db.close()


if __name__ == "__main__":
    unittest.main()
