"""Synthetic, disposable-PostgreSQL checks for event/outbox atomicity."""
import json
import os
import sys
import uuid
from pathlib import Path
from unittest import mock

import psycopg2
import pytest
from psycopg2 import sql

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from database import DatabaseHandler
from db_management import DatabaseManager, EPHEMERAL_TABLES


def test_outbox_tables_excluded_from_data_transfer():
    assert {"webhook_deliveries", "webhook_delivery_attempts"} <= EPHEMERAL_TABLES


@pytest.mark.parametrize("streaming", [False, True])
def test_export_excludes_outbox_rows(streaming):
    manager = DatabaseManager(dict(host="unused", port="5432", database="unused",
                                   user="unused", password="unused"))
    conn = mock.MagicMock()
    conn.closed = False
    cur = conn.cursor.return_value
    cur.fetchall.side_effect = [[("webhook_deliveries",), ("webhook_delivery_attempts",)], []]
    with mock.patch("psycopg2.connect", return_value=conn):
        if streaming:
            data = b"".join(manager.export_database_streaming())
        else:
            ok, _, data = manager.export_database()
            assert ok
    assert b"INSERT INTO webhook_deliveries" not in data
    assert b"INSERT INTO webhook_delivery_attempts" not in data
    assert not any("SELECT count(" in str(call) for call in cur.execute.call_args_list)


def test_merge_import_discards_outbox_rows():
    manager = DatabaseManager(dict(host="unused", port="5432", database="unused",
                                   user="unused", password="unused"))
    cursor = mock.MagicMock()
    cursor.fetchall.return_value = []
    dump = ("INSERT INTO webhook_deliveries (\"id\") VALUES (1);\n"
            "INSERT INTO webhook_delivery_attempts (\"id\") VALUES (2);\n")
    details = {}
    assert manager._import_merge(dump, cursor, mock.Mock(), details, "synthetic") == (0, 0, 0)
    assert not any("INSERT INTO" in str(call) for call in cursor.execute.call_args_list)


@pytest.fixture
def db():
    dsn = os.getenv("WEBHOOK_TEST_DISPOSABLE_DSN")
    if not dsn:
        pytest.skip("WEBHOOK_TEST_DISPOSABLE_DSN must point to a disposable database")
    schema = "webhook_atomic_" + uuid.uuid4().hex
    admin = psycopg2.connect(dsn)
    admin.autocommit = True
    with admin.cursor() as cur:
        cur.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
    handler = DatabaseHandler.__new__(DatabaseHandler)
    handler.get_connection = lambda: psycopg2.connect(dsn, options=f"-c search_path={schema}")
    handler.return_connection = lambda conn: conn.close()
    conn = handler.get_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("""
                CREATE TABLE webhook_subscriptions (
                  id serial primary key, url text, secret text, events text[],
                  is_active boolean default true, failure_count integer default 0,
                  last_triggered_at timestamp, last_failure_at timestamp,
                  last_failure_kind text, last_failure_status integer, updated_at timestamp
                );
                CREATE TABLE investigations (
                  id serial primary key, title text, incident_type text, severity text,
                  status text, analyst text, analyst_id integer, affected_systems text,
                  incident_datetime text, description text, initial_findings text,
                  actions_taken text, iocs text, recommendations text, evidence_notes text,
                  tags text, mitre_techniques text, attack_map text, merged_into_id integer,
                  origin_mission_id integer,
                  investigation_datetime timestamp, detection_datetime timestamp,
                  locked_for_editing boolean default false, locked_for_deletion boolean default false,
                  assignment_status text, status_changed_at timestamp, status_changed_by text,
                  status_changed_by_id integer, resolved_at timestamp, updated_at timestamp
                );
                CREATE TABLE investigation_status_history (
                  id serial primary key, investigation_id integer, old_status text,
                  new_status text, changed_by text, changed_by_id integer
                );
                CREATE TABLE investigation_comments (
                  id serial primary key, investigation_id integer, analyst text, analyst_id integer,
                  comment text, comment_type text
                );
                CREATE TABLE investigation_assignments (
                  id serial primary key, investigation_id integer, analyst_id integer,
                  analyst_name text, assigned_by text, assigned_by_id integer, status text
                );
                CREATE TABLE investigation_attachments (investigation_id integer);
                CREATE TABLE rule_investigation_links (investigation_id integer, rule_id integer);
                CREATE TABLE hunt_investigation_links (investigation_id integer, hunt_id integer);
                CREATE TABLE hunt_hypothesis_investigations (investigation_id integer, hypothesis_id integer);
                CREATE TABLE intel_requests (
                  id serial primary key, investigation_id integer, title text, request_type text,
                  priority text, status text, description text, context_snapshot jsonb,
                  requested_by_id integer, requested_by text, due_date timestamp,
                  assigned_to_id integer, assigned_to text, assigned_by_id integer, assigned_by text,
                  response_summary text, updated_at timestamp, completed_at timestamp
                );
                INSERT INTO webhook_subscriptions(url,events) VALUES
                ('https://example.test', ARRAY['investigation_created','status_changed',
                  'investigation_merged','comment_added','intel_request_created','intel_request_completed']);
            """)
            cur.execute((Path(__file__).resolve().parents[1] /
                         "migrations/0022_webhook_delivery.sql").read_text(encoding="utf-8"))
        conn.commit()
        yield handler
    finally:
        conn.close()
        with admin.cursor() as cur:
            cur.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))
        admin.close()


def rows(db, query):
    conn = db.get_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(query)
            return cur.fetchall()
    finally:
        conn.close()


def create_case(db, title="Original", enabled=False):
    return db.add_investigation(title, "description", "Malware", "Medium", "Open", "Assignee",
                                created_by_id=9, _webhook_event=enabled)


def events(db):
    return [(kind, key, json.loads(body)["data"]) for kind, key, body in rows(
        db, "SELECT event_type,event_key,body FROM webhook_deliveries ORDER BY id")]


def test_investigation_create_and_rollback(db):
    ident = create_case(db, enabled=True)
    assert ident
    assert events(db) == [("investigation_created", f"investigation-created:{ident}", {
        "id": ident, "title": "Original", "analyst": "Assignee",
        "severity": "Medium", "incident_type": "Malware"})]
    with mock.patch("webhook_delivery.enqueue_event", side_effect=RuntimeError("write failed")):
        assert create_case(db, "Rolled back", enabled=True) is None
    assert rows(db, "SELECT title FROM investigations ORDER BY id") == [("Original",)]
    assert len(events(db)) == 1


def test_status_history_actor_noop_reopen_and_rollback(db):
    ident = create_case(db)
    result = db.update_investigation(ident, status="Closed", analyst="New assignee", analyst_id=7,
                                     updated_by="Actor", updated_by_id=9, _webhook_event=True)
    assert result["status_changed"]
    first = events(db)[0]
    history_id = rows(db, "SELECT id FROM investigation_status_history")[0][0]
    assert first[1] == f"investigation-status-history:{history_id}"
    assert first[2] == {"investigation_id": ident, "title": "Original", "old_status": "Open",
                        "new_status": "Closed", "changed_by": "Actor"}
    assert rows(db, "SELECT changed_by,changed_by_id FROM investigation_status_history") == [("Actor", 9)]
    assert not db.update_investigation(ident, status="Closed", updated_by="Actor",
                                       _webhook_event=True)["status_changed"]
    assert len(events(db)) == 1
    with mock.patch("webhook_delivery.enqueue_event", side_effect=RuntimeError("write failed")):
        assert not db.update_investigation(ident, status="Open", updated_by="Actor", _webhook_event=True)
    assert rows(db, "SELECT status FROM investigations") == [("Closed",)]
    assert len(rows(db, "SELECT id FROM investigation_status_history")) == 1
    assert db.update_investigation(ident, status="Open", updated_by="Actor", _webhook_event=True)
    assert len(events(db)) == 2 and events(db)[1][1] != first[1]


def test_queue_full_rolls_back_status_history_and_outbox(db):
    ident = create_case(db)
    with mock.patch("webhook_delivery.MAX_PENDING", 0):
        assert not db.update_investigation(ident, status="Closed", updated_by="Actor", _webhook_event=True)
    assert rows(db, "SELECT status FROM investigations") == [("Open",)]
    assert rows(db, "SELECT id FROM investigation_status_history") == []
    assert rows(db, "SELECT id FROM investigation_comments") == []
    assert events(db) == []


def test_comment_actor_is_not_submitted_analyst(db):
    ident = create_case(db)
    comment = db.add_comment(ident, "Submitted assignee", "hello", "update", 7, _webhook_actor="Actor")
    assert events(db)[0][1:] == (f"investigation-comment:{comment}", {
        "investigation_id": ident, "comment_id": comment, "analyst": "Actor", "comment_type": "update"})
    with mock.patch("webhook_delivery.enqueue_event", side_effect=RuntimeError("write failed")):
        assert db.add_comment(ident, "Assignee", "rollback", _webhook_actor="Actor") is None
    assert rows(db, "SELECT comment FROM investigation_comments") == [("hello",)]
    assert db.add_comment(ident, "System", "not a route event", "system")
    assert len(events(db)) == 1


def test_merge_and_failure_are_atomic(db):
    target, source = create_case(db, "Target"), create_case(db, "Source")
    with mock.patch("webhook_delivery.enqueue_event", side_effect=RuntimeError("write failed")):
        assert db.merge_investigations(target, source, {"name": "Actor", "id": 9}, _webhook_event=True) is None
    assert rows(db, "SELECT status FROM investigations ORDER BY id") == [("Open",), ("Open",)]
    assert rows(db, "SELECT id FROM investigation_comments") == []
    assert db.merge_investigations(target, source, {"name": "Actor", "id": 9}, _webhook_event=True)
    event = events(db)[0]
    comment_id = rows(db, "SELECT id FROM investigation_comments")[0][0]
    assert event[1] == f"investigation-merge-comment:{comment_id}"
    assert event[2] == {"target_id": target, "source_id": source, "target_title": "Target",
                        "source_title": "Source", "merged_by": "Actor"}


def test_intel_create_complete_reopen_and_failure(db):
    ident = create_case(db)
    data = {"investigation_id": ident, "title": "Request", "request_type": "threat_intel",
            "priority": "high", "requested_by": "Actor", "requested_by_id": 9}
    with mock.patch("webhook_delivery.enqueue_event", side_effect=RuntimeError("write failed")):
        assert not db.create_intel_request(data, _webhook_event=True)[0]
    assert rows(db, "SELECT id FROM intel_requests") == []
    ok, request = db.create_intel_request(data, _webhook_event=True)
    assert ok
    req_id = request["id"]
    assert events(db)[0][1] == f"intel-request-created:{req_id}"
    with mock.patch("webhook_delivery.enqueue_event", side_effect=RuntimeError("write failed")):
        assert not db.update_intel_request(req_id, {"status": "completed"}, _webhook_event=True)[0]
    assert rows(db, "SELECT status FROM intel_requests") == [("submitted",)]
    assert db.update_intel_request(req_id, {"status": "completed"}, _webhook_event=True)[0]
    assert db.update_intel_request(req_id, {"status": "completed"}, _webhook_event=True)[0]
    assert len(events(db)) == 2
    assert db.update_intel_request(req_id, {"status": "assigned"}, _webhook_event=True)[0]
    assert db.update_intel_request(req_id, {"status": "completed"}, _webhook_event=True)[0]
    first, second = events(db)[1:]
    assert first[1] != second[1]
    assert first[2] == second[2] == {"id": req_id, "title": "Request", "investigation_id": ident}
