"""Database-free backup filtering regressions using synthetic SQL and mocks."""
from pathlib import Path
import os
import sys
import tempfile
import uuid
from unittest import mock

import psycopg2
from psycopg2 import sql
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import schema_migrations
from db_management import DatabaseManager, EPHEMERAL_TABLES, TABLE_DEPENDENCY_ORDER


CONFIG = dict(host="unused", port="1", database="unused", user="unused", password="unused")
ACTOR = {"name": "Synthetic", "email": "synthetic@example.test"}


@pytest.mark.parametrize("target", [
    "webhook_deliveries",
    "WEBHOOK_DELIVERIES",
    "public.webhook_deliveries",
    '"public"."webhook_deliveries"',
    "ONLY PUBLIC.WEBHOOK_DELIVERIES",
    "ONLY public.webhook_delivery_attempts",
])
def test_excluded_target_is_identified_in_merge_and_replace(target):
    stmt = f"INSERT INTO {target} (id) VALUES (1)"
    table, _, _ = DatabaseManager._parse_insert_parts(stmt)
    assert table in {"webhook_deliveries", "webhook_delivery_attempts"}
    manager = DatabaseManager(CONFIG)
    cur = mock.MagicMock()
    cur.fetchall.return_value = []
    details = {}
    assert manager._import_merge(stmt + ";", cur, mock.Mock(), details, "test") == (0, 0, 0)
    assert not any("INSERT INTO" in str(call) for call in cur.execute.call_args_list)


def test_integration_schedule_is_instance_local():
    assert "integration_health_schedule" in EPHEMERAL_TABLES
    assert "integration_health_schedule" not in TABLE_DEPENDENCY_ORDER


@pytest.mark.parametrize("target", [
    "integration_health_schedule",
    "PUBLIC.INTEGRATION_HEALTH_SCHEDULE",
    '"public"."integration_health_schedule"',
])
def test_integration_schedule_is_ignored_by_merge_and_replace(target):
    stmt = f"INSERT INTO {target} (id, enabled, status) VALUES (1, TRUE, 'running')"
    manager = DatabaseManager(CONFIG)
    cur = mock.MagicMock()
    cur.fetchall.return_value = []
    assert manager._import_merge(stmt + ";", cur, mock.Mock(), {}, "test") == (0, 0, 0)
    assert not any("integration_health_schedule" in str(call).lower()
                   for call in cur.execute.call_args_list)

    result, conn, cur = _replace(stmt + ";")
    assert result[0], result[1]
    assert not any(stmt.lower() in str(call).lower() for call in cur.execute.call_args_list)
    conn.commit.assert_called()


@pytest.mark.parametrize("streaming", [False, True])
def test_export_excludes_integration_schedule_rows(streaming):
    manager = DatabaseManager(CONFIG)
    conn = mock.MagicMock()
    conn.closed = False
    cur = conn.cursor.return_value
    cur.fetchall.side_effect = [[("integration_health_schedule",)], []]
    with mock.patch("psycopg2.connect", return_value=conn):
        if streaming:
            data = b"".join(manager.export_database_streaming())
        else:
            ok, _, data = manager.export_database()
            assert ok
    assert b"INSERT INTO integration_health_schedule" not in data
    assert not any("integration_health_schedule" in str(call).lower()
                   for call in cur.execute.call_args_list)


@pytest.mark.parametrize("stmt", [
    'INSERT INTO "WEBHOOK_DELIVERIES" (id) VALUES (1)',
    'INSERT INTO alternate.webhook_deliveries (id) VALUES (1)',
    'INSERT INTO ONLY (public.webhook_deliveries) (id) VALUES (1)',
    'INSERT INTO public.webhook_deliveries AS w (id) VALUES (1)',
    'INSERT INTO investigations (id) VALUES (1) RETURNING id',
    'INSERT INTO investigations (id) VALUES (1), (2)',
    'INSERT INTO investigations (id) VALUES (nextval(\'webhook_deliveries_id_seq\'))',
    'INSERT INTO investigations (id) VALUES ((SELECT 1))',
])
def test_ambiguous_or_executable_insert_rejected(stmt):
    with pytest.raises(ValueError):
        DatabaseManager._parse_insert_parts(stmt)


def test_normal_export_literals_and_identifier_folding_are_supported():
    stmt = """INSERT INTO PUBLIC.Investigations
        ("id", title, payload, occurred_at, tags, raw)
        VALUES (12, E'quote\\' and comma, here', '{"a":1}'::jsonb,
                '2026-01-01T00:00:00'::timestamp, ARRAY[E'a', E'b']::text[], '\\x1234'::bytea)"""
    table, cols, values = DatabaseManager._parse_insert_parts(stmt)
    assert table == "investigations"
    assert cols == ["id", "title", "payload", "occurred_at", "tags", "raw"]
    assert len(values) == len(cols)


def test_statement_parser_handles_nested_comments_and_rejects_ambiguous_sql():
    parse = DatabaseManager._parse_sql_statements
    assert parse("/* outer /* nested */ INSERT INTO webhook_deliveries (id) VALUES (1); */ "
                 "INSERT INTO investigations (id) VALUES (2);") == [
                     "INSERT INTO investigations (id) VALUES (2)"]
    for sql in ("/* never ends", "INSERT INTO x (id) VALUES ('oops)",
                'INSERT INTO "broken (id) VALUES (1)', "SELECT $$;INSERT INTO x VALUES (1);$$"):
        with pytest.raises(ValueError):
            parse(sql)


def _replace(dump, *, sequence_rows=()):
    manager = DatabaseManager(CONFIG)
    conn = mock.MagicMock()
    conn.closed = False
    cur = conn.cursor.return_value
    last = [""]
    def execute(query, *args):
        last[0] = str(query)
    def fetchone():
        if "pg_try_advisory_xact_lock" in last[0]:
            return (True,)
        if "SELECT id, email FROM analyst_profiles" in last[0]:
            return (1, "synthetic@example.test")
        if "to_regclass" in last[0]:
            return (None,)
        if "COALESCE(MAX(" in last[0]:
            return (42,)
        return None
    cur.execute.side_effect = execute
    cur.fetchone.side_effect = fetchone
    cur.fetchall.return_value = list(sequence_rows)
    with tempfile.TemporaryDirectory() as directory, \
         mock.patch.dict("os.environ", {"METIS_BACKUP_DIR": directory}), \
         mock.patch("psycopg2.connect", return_value=conn), \
         mock.patch.object(manager, "export_database", return_value=(False, "synthetic", None)):
        result = manager.import_database(dump.encode(), mode="replace",
                                         allow_missing_backup=True, audit_actor=ACTOR)
    return result, conn, cur


def test_replace_skips_ephemeral_targets_and_untrusted_setval():
    dump = """
       INSERT INTO WEBHOOK_DELIVERIES (id) VALUES (1);
       INSERT INTO ONLY public.webhook_delivery_attempts (id) VALUES (2);
       INSERT INTO ONLY public.webhook_subscriptions (id, name) VALUES (5, E'test');
       SELECT setval('webhook_deliveries_id_seq', 999, true);
       SELECT setval('webhook_subscriptions_id_seq', 5, true);
    """
    result, conn, cur = _replace(dump, sequence_rows=[
        ("webhook_deliveries_id_seq", "webhook_deliveries", "id"),
        ("webhook_delivery_attempts_id_seq", "webhook_delivery_attempts", "id"),
        ("webhook_subscriptions_id_seq", "webhook_subscriptions", "id"),
    ])
    assert result[0], result[1]
    calls = cur.execute.call_args_list
    assert not any("INSERT INTO WEBHOOK_DELIVERIES" in str(c) or
                   "INSERT INTO ONLY public.webhook_delivery_attempts" in str(c) for c in calls)
    assert any("INSERT INTO ONLY public.webhook_subscriptions" in str(c) for c in calls)
    assert not any("SELECT setval('webhook" in str(c) for c in calls)
    setvals = [c.args[1] for c in calls if len(c.args) > 1 and
               "setval" in str(c.args[0]).lower()]
    assert setvals == [("webhook_subscriptions_id_seq", 42)]
    conn.commit.assert_called()


@pytest.mark.parametrize("stmt", [
    "INSERT INTO ONLY (public.webhook_deliveries) (id) VALUES (1);",
    "INSERT INTO public.webhook_deliveries AS x (id) VALUES (1);",
    "INSERT INTO investigations (id) VALUES (nextval('webhook_deliveries_id_seq'));",
    "SELECT setval('webhook_deliveries_id_seq', 1, true) FROM investigations;",
    "SELECT pg_catalog.setval('webhook_deliveries_id_seq', 1, true);",
])
def test_replace_fails_before_truncate_on_ambiguous_input(stmt):
    result, conn, cur = _replace(stmt)
    assert not result[0]
    assert not any("TRUNCATE" in str(c) for c in cur.execute.call_args_list)
    conn.rollback.assert_called()


@pytest.mark.parametrize("streaming", [False, True])
def test_both_export_modes_omit_ephemeral_sequences(streaming):
    manager = DatabaseManager(CONFIG)
    conn = mock.MagicMock()
    conn.closed = False
    cur = conn.cursor.return_value
    cur.fetchall.side_effect = [[], [
        ("webhook_deliveries_id_seq", "webhook_deliveries", "id"),
        ("webhook_delivery_attempts_id_seq", "webhook_delivery_attempts", "id"),
        ("webhook_subscriptions_id_seq", "webhook_subscriptions", "id"),
    ]]
    cur.fetchone.return_value = (4,)
    with mock.patch("psycopg2.connect", return_value=conn):
        if streaming:
            data = b"".join(manager.export_database_streaming())
        else:
            ok, _, data = manager.export_database()
            assert ok
    assert b"webhook_deliveries_id_seq" not in data
    assert b"webhook_delivery_attempts_id_seq" not in data
    assert b"webhook_subscriptions_id_seq" in data


def test_merge_sequence_repair_skips_ephemeral_tables():
    manager = DatabaseManager(CONFIG)
    cur = mock.MagicMock()
    cur.fetchall.return_value = [
        ("webhook_deliveries_id_seq", "webhook_deliveries", "id"),
        ("webhook_delivery_attempts_id_seq", "webhook_delivery_attempts", "id"),
        ("investigations_id_seq", "investigations", "id"),
    ]
    cur.fetchone.return_value = (9,)
    assert manager._import_merge("", cur, mock.Mock(), {}, "test") == (0, 0, 0)
    calls = cur.execute.call_args_list
    assert any(len(c.args) > 1 and c.args[1] == ("investigations_id_seq", 9) for c in calls)
    assert not any("webhook_deliveries_id_seq" in str(c) or
                   "webhook_delivery_attempts_id_seq" in str(c) for c in calls)


@pytest.fixture
def schedule_database():
    dsn = os.getenv("BACKUP_SCHEDULE_DISPOSABLE_DSN")
    if not dsn:
        pytest.skip("BACKUP_SCHEDULE_DISPOSABLE_DSN is required")
    config = psycopg2.extensions.parse_dsn(dsn)
    if (config.get("host") not in ("127.0.0.1", "localhost")
            or config.get("port") != "1978"
            or not config.get("dbname", "").startswith("metis_disposable_")):
        raise RuntimeError("An explicitly named local disposable database is required")

    connect_original = psycopg2.connect
    schema = "schedule_backup_" + uuid.uuid4().hex
    root = connect_original(dsn)
    with root, root.cursor() as cur:
        cur.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
        cur.execute("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")
        for (table,) in cur.fetchall():
            cur.execute(sql.SQL("CREATE TABLE {}.{} (LIKE public.{} INCLUDING ALL)").format(
                sql.Identifier(schema), sql.Identifier(table), sql.Identifier(table)))
        cur.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(schema)))
        cur.execute("""INSERT INTO analyst_profiles
                       (id, first_name, last_name, team_name, location, email, is_admin)
                       VALUES (1, 'Synthetic', 'Admin', 'Test', 'Test',
                               'synthetic@example.test', TRUE)""")
        cur.execute("INSERT INTO schema_migrations (version, description) VALUES (6, 'baseline'), (26, 'schedule')")
        cur.execute("""INSERT INTO integration_health_schedule
                       (id, enabled, status, interval_seconds, selections, results)
                       VALUES (1, TRUE, 'running', 600, '[{"source_id":42}]', '{"42":{"health":"healthy"}}')""")

    class Cursor:
        def __init__(self, cursor):
            self.cursor = cursor

        def execute(self, query, params=None):
            if isinstance(query, str):
                query = query.replace("schemaname = 'public'", "schemaname = current_schema()")
                query = query.replace("sequence_schema = 'public'", "sequence_schema = current_schema()")
            return self.cursor.execute(query, params)

        def __getattr__(self, name):
            return getattr(self.cursor, name)

    class Connection:
        def __init__(self):
            self.connection = connect_original(dsn, options=f"-c search_path={schema}")

        @property
        def autocommit(self):
            return self.connection.autocommit

        @autocommit.setter
        def autocommit(self, value):
            self.connection.autocommit = value

        def cursor(self, *args, **kwargs):
            return Cursor(self.connection.cursor(*args, **kwargs))

        def __getattr__(self, name):
            return getattr(self.connection, name)

    def connect(**kwargs):
        return Connection()

    manager = DatabaseManager(CONFIG)
    try:
        yield root, schema, manager, connect
    finally:
        root.rollback()
        with root, root.cursor() as cur:
            cur.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))
        root.close()


def _schedule_row(root, schema):
    with root, root.cursor() as cur:
        cur.execute(sql.SQL("""SELECT id, enabled, status, interval_seconds, selections, results
                               FROM {}.integration_health_schedule""").format(sql.Identifier(schema)))
        return cur.fetchone()


def _run_schedule_import(manager, connect, mode, *, dry_run=False):
    with tempfile.TemporaryDirectory() as directory, \
         mock.patch.dict(os.environ, {"METIS_BACKUP_DIR": directory}), \
         mock.patch("db_management.psycopg2.connect", side_effect=connect), \
         mock.patch.object(manager, "export_database", return_value=(True, "ok", b"-- synthetic")):
        return manager.import_database(
            b"INSERT INTO integration_health_schedule (id, enabled) VALUES (1, TRUE);",
            mode=mode, dry_run=dry_run)


@pytest.mark.parametrize("mode", ["merge", "replace"])
@pytest.mark.parametrize("existing", [False, True])
def test_import_recovers_missing_schedule_without_changing_existing(schedule_database, mode, existing):
    root, schema, manager, connect = schedule_database
    before = _schedule_row(root, schema)
    if not existing:
        with root, root.cursor() as cur:
            cur.execute(sql.SQL("DELETE FROM {}.integration_health_schedule").format(sql.Identifier(schema)))
    ok, message, _ = _run_schedule_import(manager, connect, mode)
    assert ok, message
    assert _schedule_row(root, schema) == (before if existing else (1, False, "idle", 900, [], {}))


def test_merge_dry_run_does_not_recreate_schedule(schedule_database):
    root, schema, manager, connect = schedule_database
    with root, root.cursor() as cur:
        cur.execute(sql.SQL("DELETE FROM {}.integration_health_schedule").format(sql.Identifier(schema)))
    ok, message, _ = _run_schedule_import(manager, connect, "merge", dry_run=True)
    assert ok, message
    assert _schedule_row(root, schema) is None


def test_clear_recreates_disabled_schedule_and_preserves_migration_ledger(schedule_database):
    root, schema, manager, connect = schedule_database
    migration = Path(__file__).resolve().parents[1] / "migrations" / "0026_integration_health_schedule.sql"
    with tempfile.TemporaryDirectory() as directory:
        (Path(directory) / migration.name).write_text(migration.read_text(encoding="utf-8"), encoding="utf-8")

        def initialize():
            with root, root.cursor() as cur:
                cur.execute(sql.SQL("SET LOCAL search_path TO {}").format(sql.Identifier(schema)))
                assert schema_migrations.apply_pending_migrations(cur, Path(directory)) == []
            return True, "ok"

        handler = mock.Mock()
        handler.init_database.side_effect = initialize
        with mock.patch("db_management.psycopg2.connect", side_effect=connect), \
             mock.patch("database.DatabaseHandler", return_value=handler):
            ok, message = manager.clear_database("synthetic@example.test")
    assert ok, message
    handler.close.assert_called_once()
    assert _schedule_row(root, schema) == (1, False, "idle", 900, [], {})
    with root, root.cursor() as cur:
        cur.execute(sql.SQL("SELECT version FROM {}.schema_migrations ORDER BY version").format(sql.Identifier(schema)))
        assert cur.fetchall() == [(6,), (26,)]


@pytest.mark.parametrize("failure", ["return", "raise"])
def test_clear_reports_post_commit_initialization_failure(schedule_database, failure):
    root, schema, manager, connect = schedule_database
    handler = mock.Mock()
    if failure == "raise":
        handler.init_database.side_effect = RuntimeError("synthetic")
    else:
        handler.init_database.return_value = (False, "synthetic")
    with mock.patch("db_management.psycopg2.connect", side_effect=connect), \
         mock.patch("database.DatabaseHandler", return_value=handler):
        ok, message = manager.clear_database("synthetic@example.test")
    assert not ok
    assert "Database cleared" in message
    handler.close.assert_called_once()
    assert _schedule_row(root, schema) == (1, False, "idle", 900, [], {})


@pytest.mark.parametrize("operation", ["clear", "merge", "replace"])
def test_schedule_recovery_failure_rolls_back_operation(schedule_database, operation):
    root, schema, manager, connect = schedule_database
    with root, root.cursor() as cur:
        cur.execute(sql.SQL("SET LOCAL search_path TO {}").format(sql.Identifier(schema)))
        if operation != "clear":
            cur.execute("DELETE FROM integration_health_schedule")
        cur.execute("""CREATE FUNCTION reject_schedule_insert() RETURNS trigger LANGUAGE plpgsql
                       AS $$ BEGIN RAISE EXCEPTION 'synthetic insert failure'; END $$""")
        cur.execute("""CREATE TRIGGER reject_schedule BEFORE INSERT ON integration_health_schedule
                       FOR EACH ROW EXECUTE FUNCTION reject_schedule_insert()""")
    if operation == "clear":
        with mock.patch("db_management.psycopg2.connect", side_effect=connect), \
             mock.patch("database.DatabaseHandler") as handler:
            ok, _ = manager.clear_database("synthetic@example.test")
            handler.assert_not_called()
        assert _schedule_row(root, schema)[1:4] == (True, "running", 600)
        with root, root.cursor() as cur:
            cur.execute(sql.SQL("SELECT count(*) FROM {}.schema_migrations").format(sql.Identifier(schema)))
            assert cur.fetchone() == (2,)
    else:
        ok, _, _ = _run_schedule_import(manager, connect, operation)
        assert _schedule_row(root, schema) is None
    assert not ok
