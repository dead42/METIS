"""Synthetic PostgreSQL regression checks; opt in with METIS_TEST_DATABASE_DSN.

The DSN must point to a disposable database. Each run creates and drops its own
schema and never uses the application's configured database.
"""
import asyncio
import os
import pathlib
import sys
import threading
import time
import unittest
import uuid
from types import SimpleNamespace
from unittest import mock

import psycopg2

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from database import DatabaseHandler
from models import InvestigationUpdate


@unittest.skipUnless(os.getenv("METIS_TEST_DATABASE_DSN"), "disposable database DSN required")
class PersistenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dsn = os.environ["METIS_TEST_DATABASE_DSN"]
        cls.schema = "persistence_" + uuid.uuid4().hex
        conn = psycopg2.connect(cls.dsn)
        conn.autocommit = True
        cur = conn.cursor()
        cur.execute(f'CREATE SCHEMA "{cls.schema}"')
        cur.execute(f'SET search_path TO "{cls.schema}"')
        cur.execute("""
            CREATE TABLE investigations (
              id integer primary key, title text, incident_type text, severity text,
              status text, analyst text, analyst_id integer, affected_systems text,
              incident_datetime text, description text, initial_findings text,
              actions_taken text, iocs text, recommendations text, evidence_notes text,
              tags text, mitre_techniques text, investigation_datetime timestamp,
              detection_datetime timestamp, locked_for_editing boolean default false,
              locked_for_deletion boolean default false, assignment_status text,
              status_changed_at timestamp, status_changed_by text, status_changed_by_id integer,
              resolved_at timestamp, updated_at timestamp
            );
            CREATE TABLE investigation_status_history (
              investigation_id integer, old_status text, new_status text,
              changed_by text, changed_by_id integer
            );
            CREATE TABLE investigation_comments (
              id serial primary key,
              investigation_id integer, analyst text, analyst_id integer,
              comment text, comment_type text
            );
            CREATE TABLE investigation_attachments (
              id serial primary key, investigation_id integer, filename text,
              file_type text, file_data bytea, file_size integer, uploaded_by text,
              uploaded_by_id integer, description text, created_at timestamp default current_timestamp,
              timeline_order integer default 0,
              comment_id integer references investigation_comments(id) on delete set null
            );
            CREATE TABLE investigation_assignments (
              id serial primary key, investigation_id integer, analyst_id integer,
              analyst_name text, assigned_by text, assigned_by_id integer, status text,
              created_at timestamp default current_timestamp, responded_at timestamp
            )
        """)
        conn.close()
        cls.handler = DatabaseHandler.__new__(DatabaseHandler)
        cls.handler.get_connection = lambda: psycopg2.connect(cls.dsn, options=f"-c search_path={cls.schema}")
        cls.handler.return_connection = lambda conn: conn.close()

    @classmethod
    def tearDownClass(cls):
        conn = psycopg2.connect(cls.dsn)
        conn.autocommit = True
        conn.cursor().execute(f'DROP SCHEMA "{cls.schema}" CASCADE')
        conn.close()

    def setUp(self):
        conn = self.handler.get_connection()
        cur = conn.cursor()
        cur.execute("TRUNCATE investigations, investigation_comments, investigation_attachments, investigation_status_history, investigation_assignments")
        cur.execute("""INSERT INTO investigations
            (id,title,incident_type,severity,status,analyst,analyst_id,description,iocs,tags,mitre_techniques)
            VALUES (1,'Original','Malware','Medium','Open','Assignee',1,'Original description','{}','[]','[]')""")
        conn.commit()
        conn.close()

    def rows(self, sql):
        conn = self.handler.get_connection()
        cur = conn.cursor()
        cur.execute(sql)
        result = cur.fetchall()
        conn.close()
        return result

    def test_waiting_writer_merges_locked_current_row(self):
        conn = self.handler.get_connection()
        cur = conn.cursor()
        cur.execute("UPDATE investigations SET title='First writer' WHERE id=1")
        result = []
        worker = threading.Thread(target=lambda: result.append(
            self.handler.update_investigation(1, description="Second writer", updated_by="Actor", updated_by_id=9)))
        worker.start()
        time.sleep(0.2)
        self.assertTrue(worker.is_alive())
        conn.commit()
        conn.close()
        worker.join(5)
        self.assertFalse(worker.is_alive())
        self.assertTrue(result[0])
        self.assertEqual(self.rows("SELECT title,description FROM investigations"), [("First writer", "Second writer")])

    def test_notes_history_assignment_and_actor_are_atomic(self):
        result = self.handler.update_investigation(
            1, status="Closed", analyst="New assignee", analyst_id=2,
            updated_by="Actor", updated_by_id=9, handoff_note="  handoff  ", closure_note=" closed ")
        self.assertTrue(result)
        self.assertEqual(self.rows("SELECT status,analyst_id,assignment_status,status_changed_by,status_changed_by_id,resolved_at IS NOT NULL FROM investigations"),
                         [("Closed", 2, "pending", "Actor", 9, True)])
        self.assertEqual(self.rows("SELECT old_status,new_status,changed_by,changed_by_id FROM investigation_status_history"),
                         [("Open", "Closed", "Actor", 9)])
        self.assertEqual(self.rows("SELECT analyst_id,assigned_by,assigned_by_id FROM investigation_assignments"),
                         [(2, "Actor", 9)])
        notes = self.rows("SELECT analyst,analyst_id,comment FROM investigation_comments")
        self.assertTrue(all(row[:2] == ("Actor", 9) for row in notes))
        self.assertTrue(any("handoff" in row[2] for row in notes))
        self.assertTrue(any("closed" in row[2] for row in notes))

    def test_failed_required_comment_rolls_back_everything(self):
        conn = self.handler.get_connection()
        cur = conn.cursor()
        cur.execute("ALTER TABLE investigation_comments ADD CONSTRAINT reject_note CHECK (comment NOT LIKE '%FAIL_NOTE%')")
        conn.commit()
        conn.close()
        try:
            result = self.handler.update_investigation(1, status="Closed", analyst="New", analyst_id=2,
                updated_by="Actor", updated_by_id=9, closure_note="FAIL_NOTE")
            self.assertFalse(result)
            self.assertEqual(self.rows("SELECT status,analyst_id FROM investigations"), [("Open", 1)])
            self.assertEqual(self.rows("SELECT * FROM investigation_status_history"), [])
            self.assertEqual(self.rows("SELECT * FROM investigation_assignments"), [])
            self.assertEqual(self.rows("SELECT * FROM investigation_comments"), [])
        finally:
            conn = self.handler.get_connection()
            conn.cursor().execute("ALTER TABLE investigation_comments DROP CONSTRAINT reject_note")
            conn.commit()
            conn.close()

    def test_note_requires_actual_transition(self):
        with self.assertRaises(ValueError):
            self.handler.update_investigation(1, handoff_note="not reassigned")
        with self.assertRaises(ValueError):
            self.handler.update_investigation(1, status="Open", closure_note="not closed")
        self.assertEqual(self.rows("SELECT status FROM investigations"), [("Open",)])

    def test_assignment_response_is_atomic_and_rechecks_assignee(self):
        self.assertFalse(self.handler.update_assignment_status(1, 2, "accepted", "Wrong"))
        self.assertFalse(self.handler.update_assignment_status(1, 1, "accepted", "Assignee"))
        conn = self.handler.get_connection()
        conn.cursor().execute("INSERT INTO investigation_assignments (investigation_id, analyst_id, status) VALUES (1, 1, 'pending')")
        conn.commit()
        conn.close()
        self.assertTrue(self.handler.update_assignment_status(1, 1, "accepted", "Assignee"))
        self.assertFalse(self.handler.update_assignment_status(1, 1, "declined", "Assignee"))
        self.assertEqual(self.rows("SELECT assignment_status FROM investigations"), [("accepted",)])
        self.assertEqual(self.rows("SELECT analyst,analyst_id,comment_type FROM investigation_comments"),
                         [("Assignee", 1, "assignment")])

    def test_locked_case_cannot_change_fields_by_resubmitting_lock(self):
        conn = self.handler.get_connection()
        conn.cursor().execute("UPDATE investigations SET locked_for_editing=true WHERE id=1")
        conn.commit()
        conn.close()
        with self.assertRaises(ValueError):
            self.handler.update_investigation(1, title="Unexpected", locked_for_editing=True, _check_edit_lock=True)
        self.assertEqual(self.rows("SELECT title FROM investigations"), [("Original",)])

    def test_unassign_clears_analyst_and_assignment_status(self):
        result = self.handler.update_investigation(1, analyst_id=None, updated_by="Actor", updated_by_id=9)
        self.assertTrue(result["analyst_changed"])
        self.assertEqual(self.rows("SELECT analyst_id, analyst, assignment_status FROM investigations"), [(None, "Unassigned", None)])
        self.assertEqual(self.rows("SELECT * FROM investigation_assignments"), [])

    def test_attachment_links_only_to_comment_in_same_case_and_survives_comment_deletion(self):
        conn = self.handler.get_connection()
        cur = conn.cursor()
        cur.execute("INSERT INTO investigation_comments (investigation_id, analyst, comment) VALUES (1, 'Actor', 'Evidence') RETURNING id")
        comment_id = cur.fetchone()[0]
        cur.execute("INSERT INTO investigation_comments (investigation_id, analyst, comment) VALUES (2, 'Actor', 'Other case') RETURNING id")
        other_id = cur.fetchone()[0]
        conn.commit()
        conn.close()
        with self.assertRaises(ValueError):
            self.handler.add_attachment(1, "evidence.txt", b"evidence", "text/plain", "Actor", comment_id=other_id)
        attachment_id = self.handler.add_attachment(1, "evidence.txt", b"evidence", "text/plain", "Actor", comment_id=comment_id)
        self.assertEqual(self.handler.get_attachments(1)[0]["comment_id"], comment_id)
        conn = self.handler.get_connection()
        conn.cursor().execute("DELETE FROM investigation_comments WHERE id = %s", (comment_id,))
        conn.commit()
        conn.close()
        self.assertEqual(self.handler.get_attachments(1)[0]["id"], attachment_id)
        self.assertIsNone(self.handler.get_attachments(1)[0]["comment_id"])

    def test_attachment_multipart_contract_with_real_database(self):
        from fastapi.testclient import TestClient
        import main
        conn = self.handler.get_connection()
        cur = conn.cursor()
        cur.execute("INSERT INTO investigation_comments (investigation_id, analyst, comment) VALUES (1, 'Actor', 'Evidence') RETURNING id")
        comment_id = cur.fetchone()[0]
        cur.execute("INSERT INTO investigation_comments (investigation_id, analyst, comment) VALUES (2, 'Actor', 'Other case') RETURNING id")
        other_id = cur.fetchone()[0]
        conn.commit()
        conn.close()
        user = SimpleNamespace(analyst_name="Actor", analyst_id=9, email="actor@example.invalid",
                               is_admin=False, must_change_password=False)
        client = TestClient(main.app)
        with mock.patch.object(main, "db", self.handler), \
             mock.patch.object(main.Session, "get_session", return_value=user):
            def upload(link):
                return client.post("/api/investigations/1/attachments",
                                   files={"file": ("evidence.txt", b"evidence", "text/plain")},
                                   data={"uploaded_by": "Actor", "comment_id": str(link)},
                                   cookies={"session_token": "t", "csrf_token": "csrf"},
                                   headers={"X-CSRF-Token": "csrf"})
            created = upload(comment_id)
            self.assertEqual(created.status_code, 200, created.text)
            self.assertEqual(created.json()["comment_id"], comment_id)
            rejected = upload(other_id)
            self.assertEqual(rejected.status_code, 400, rejected.text)
            listed = client.get("/api/investigations/1/attachments", cookies={"session_token": "t"})
            self.assertEqual(listed.status_code, 200, listed.text)
            self.assertEqual(listed.json()[0]["comment_id"], comment_id)


class ModelTests(unittest.TestCase):
    def test_invalid_status_rejected_and_notes_optional(self):
        self.assertIsNone(InvestigationUpdate().closure_note)
        with self.assertRaises(ValueError):
            InvestigationUpdate(status="Invented")


class ContextualHelperTests(unittest.TestCase):
    def test_strict_errors_are_opt_in(self):
        handler = DatabaseHandler.__new__(DatabaseHandler)
        handler.get_connection = mock.Mock(side_effect=RuntimeError("synthetic failure"))
        methods = ("contextual_search_rules", "contextual_search_ipam",
                   "contextual_search_investigations", "contextual_search_comments",
                   "contextual_search_board", "contextual_search_resources",
                   "contextual_search_threat_actors", "contextual_search_intel",
                   "contextual_search_hunts", "contextual_search_links")
        for name in methods:
            method = getattr(handler, name)
            with self.subTest(name=name):
                self.assertFalse(any(method().values()) if name.endswith("_links") else method())
                with self.assertRaises(RuntimeError):
                    method(raise_on_error=True)


@unittest.skipUnless(os.getenv("METIS_TEST_DATABASE_DSN"), "disposable database DSN required")
class RouteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # main creates a pool on import: bind it explicitly to the disposable DB.
        config = psycopg2.extensions.parse_dsn(os.environ["METIS_TEST_DATABASE_DSN"])
        os.environ.update({"DATABASE_HOST": config["host"], "DATABASE_PORT": config["port"],
                           "DATABASE_NAME": config["dbname"], "DATABASE_USER": config["user"],
                           "DATABASE_PASSWORD": config["password"]})
        import main
        cls.main = main
        cls.user = SimpleNamespace(analyst_name="Actor", analyst_id=9, email="actor@example.invalid")

    def test_failed_update_does_not_notify_and_uses_authenticated_actor(self):
        m = self.main
        fake = mock.Mock()
        fake.get_investigation.return_value = {"id": 1, "status": "Open"}
        fake.update_investigation.return_value = False
        with mock.patch.object(m, "db", fake), mock.patch.object(m, "get_current_user", return_value=self.user), \
             mock.patch.object(m, "dispatch_webhooks") as webhook, \
             mock.patch.object(m, "broadcast_notification") as notify:
            with self.assertRaises(m.HTTPException) as exc:
                asyncio.run(m.update_investigation(1, InvestigationUpdate(
                    status="Closed", updated_by="Impostor", updated_by_id=55), "token"))
            self.assertEqual(exc.exception.status_code, 500)
            self.assertEqual(fake.update_investigation.call_args.kwargs["updated_by"], "Actor")
            self.assertEqual(fake.update_investigation.call_args.kwargs["updated_by_id"], 9)
            webhook.assert_not_called()
            notify.assert_not_called()

    def test_bulk_count_excludes_failures_and_noops(self):
        m = self.main
        fake = mock.Mock()
        fake.get_investigation.return_value = {"id": 1, "title": "Synthetic"}
        fake.update_investigation.side_effect = [
            {"status_changed": True, "old_status": "Open"},
            {"status_changed": False, "old_status": "Closed"}, False]
        with mock.patch.object(m, "db", fake), mock.patch.object(m, "get_current_user", return_value=self.user), \
             mock.patch.object(m, "dispatch_webhooks") as webhook:
            result = asyncio.run(m.bulk_update_status(
                {"investigation_ids": [1, 2, 3], "status": "Closed"}, "token"))
        self.assertEqual(result["updated_count"], 1)
        self.assertEqual(len(result["errors"]), 1)
        self.assertEqual(webhook.call_count, 1)
        self.assertEqual(fake.update_investigation.call_args.kwargs["updated_by_id"], 9)

    def test_attachment_validation_keeps_400(self):
        m = self.main
        file = SimpleNamespace(filename="bad.exe", content_type="application/x-bad")
        fake = mock.Mock()
        fake.get_investigation.return_value = {"id": 1}
        with mock.patch.object(m, "db", fake), mock.patch.object(m, "get_current_user", return_value=self.user):
            with self.assertRaises(m.HTTPException) as exc:
                asyncio.run(m.upload_attachment(1, file, "Actor", 9, None, "token"))
        self.assertEqual(exc.exception.status_code, 400)

    def test_attachment_route_passes_comment_and_rejects_wrong_case(self):
        m = self.main
        fake = mock.Mock()
        fake.get_investigation.return_value = {"id": 1}
        fake.add_attachment.return_value = 10
        fake.get_attachments.return_value = [{"id": 10, "comment_id": 12}]
        def file():
            return SimpleNamespace(filename="evidence.txt", content_type="text/plain",
                                   read=mock.AsyncMock(side_effect=[b"evidence", b""]))
        with mock.patch.object(m, "db", fake), mock.patch.object(m, "get_current_user", return_value=self.user):
            result = asyncio.run(m.upload_attachment(1, file(), "Actor", 9, None, "token", 12))
            self.assertEqual(result["comment_id"], 12)
            self.assertEqual(fake.add_attachment.call_args.kwargs["comment_id"], 12)
            fake.add_attachment.side_effect = ValueError("Comment does not belong to this investigation")
            with self.assertRaises(m.HTTPException) as exc:
                asyncio.run(m.upload_attachment(1, file(), "Actor", 9, None, "token", 13))
            self.assertEqual(exc.exception.status_code, 400)

    def test_unassignment_does_not_notify_or_fail_after_commit(self):
        m = self.main
        fake = mock.Mock()
        fake.get_investigation.return_value = {"id": 1, "status": "Open"}
        fake.update_investigation.return_value = {"analyst_changed": True, "new_analyst_id": None}
        with mock.patch.object(m, "db", fake), mock.patch.object(m, "get_current_user", return_value=self.user), \
             mock.patch.object(m, "broadcast_targeted_notification") as notify:
            asyncio.run(m.update_investigation(1, InvestigationUpdate(analyst_id=None), "token"))
            notify.assert_not_called()
            fake.get_analyst_profile.assert_not_called()

    def test_clone_maps_attachment_to_copied_comment(self):
        m = self.main
        fake = mock.Mock()
        fake.get_investigation.return_value = {"id": 1, "title": "Synthetic"}
        fake.add_investigation.return_value = 2
        fake.get_comments.return_value = [{"id": 11, "comment": "Evidence"}]
        fake.add_comment.side_effect = [21, 22]
        fake.get_attachments.return_value = [{"id": 12, "comment_id": 11}]
        fake.get_attachment_data.return_value = {"filename": "evidence.txt", "file_data": b"data"}
        fake.add_attachment.return_value = 23
        fake.get_attachment_comments.return_value = []
        with mock.patch.object(m, "db", fake), mock.patch.object(m, "get_current_user", return_value=self.user):
            asyncio.run(m.clone_investigation(1, {}, "token"))
        self.assertEqual(fake.add_attachment.call_args.kwargs["comment_id"], 21)

    def test_contextual_status_distinguishes_failure_and_empty(self):
        m = self.main
        fake = mock.Mock()
        fake.contextual_search_rules.side_effect = RuntimeError("synthetic")
        for name in ("ipam", "investigations", "comments", "board", "resources",
                     "threat_actors", "intel", "hunts"):
            getattr(fake, "contextual_search_" + name).return_value = []
        with mock.patch.object(m, "db", fake), mock.patch.object(m, "get_current_user", return_value=self.user), \
             mock.patch.object(m, "ds_manager") as manager, mock.patch.object(m, "es_service") as es:
            manager.get_enabled.return_value = []
            es.is_configured = False
            result = asyncio.run(m.contextual_suggestions("malware", 10, "token"))
        self.assertEqual(result["source_status"]["rules"], "failed")
        self.assertEqual(result["source_status"]["investigations"], "no_match")
        self.assertEqual(result["source_status"]["ipam"], "not_checked")
        self.assertEqual(result["source_status"]["elasticsearch"], "not_checked")
        self.assertTrue(fake.contextual_search_rules.call_args.kwargs["raise_on_error"])


if __name__ == "__main__":
    unittest.main()
