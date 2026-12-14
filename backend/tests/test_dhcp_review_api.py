"""Main-app authorization and queue-capacity API regressions."""
import pathlib
import os
import sys
import unittest
import uuid
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import main
import psycopg2
from psycopg2 import sql
from db_management import DatabaseManager
from ipam_dhcp_review import DhcpReviewCapacityError


class DhcpReviewMainApiTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(main.app)
        self.cookies = {"session_token": "synthetic", "csrf_token": "csrf"}
        self.headers = {"X-CSRF-Token": "csrf"}
        self.user = SimpleNamespace(analyst_id=1, analyst_name="Reviewer",
                                    email="reviewer@example.test", is_admin=False,
                                    must_change_password=False)

    def test_review_endpoints_require_admin(self):
        with patch.object(main.Session, "get_session", return_value=self.user):
            for method, url, kwargs in [
                ("get", "/api/admin/ipam/dhcp-reviews", {}),
                ("get", "/api/admin/ipam/dhcp-reviews/1", {}),
                ("post", "/api/admin/ipam/dhcp-reviews/1/decision",
                 {"json": {"action": "dismiss", "version": 1, "note": "reason"}}),
                ("delete", "/api/admin/ipam/dhcp-reviews/1", {}),
            ]:
                response = getattr(self.client, method)(url, cookies=self.cookies,
                                                        headers=self.headers, **kwargs)
                self.assertEqual(response.status_code, 403, response.text)

    def test_capacity_failure_is_503_and_does_not_log_success(self):
        self.user.is_admin = True
        with patch.object(main.Session, "get_session", return_value=self.user), \
             patch.object(main, "ingest_dhcp_leases", new=AsyncMock(
                 side_effect=DhcpReviewCapacityError("queue full"))), \
             patch.object(main.db, "add_audit_log") as audit:
            response = self.client.post("/api/ipam/dhcp/ingest", json={},
                                        cookies=self.cookies, headers=self.headers)
        self.assertEqual(response.status_code, 503)
        audit.assert_not_called()


@unittest.skipUnless(os.getenv("METIS_DISPOSABLE_TEST_DSN"), "requires disposable PostgreSQL")
class DhcpReviewMergeTests(unittest.TestCase):
    def setUp(self):
        self.dsn = os.environ["METIS_DISPOSABLE_TEST_DSN"]
        self.schema = "dhcp_merge_" + uuid.uuid4().hex
        self.conn = psycopg2.connect(self.dsn)
        with self.conn.cursor() as cur:
            cur.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(self.schema)))
            cur.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(self.schema)))
            cur.execute("""
                CREATE TABLE ipam_entries (
                    id serial PRIMARY KEY, network text, network_location text,
                    imported_from text, imported_at timestamp
                );
                CREATE TABLE external_data_sources (id integer PRIMARY KEY);
                CREATE TABLE ipam_dhcp_review_tombstones (
                    id bigserial PRIMARY KEY, review_key uuid NOT NULL UNIQUE,
                    deleted_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE ipam_dhcp_reviews (
                    id bigserial PRIMARY KEY, review_key uuid NOT NULL DEFAULT gen_random_uuid() UNIQUE,
                    reason text NOT NULL, evidence jsonb NOT NULL, status text NOT NULL DEFAULT 'pending',
                    ipam_entry_id integer REFERENCES ipam_entries(id),
                    data_source_id integer REFERENCES external_data_sources(id)
                );
                CREATE TABLE audit_log (
                    id serial PRIMARY KEY, action text, category text, target_type text,
                    target_id integer, details jsonb
                )
            """)
        self.conn.commit()
        self.manager = DatabaseManager({})

    def tearDown(self):
        self.conn.rollback()
        with self.conn.cursor() as cur:
            cur.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(self.schema)))
        self.conn.commit()
        self.conn.close()

    def merge(self, dump):
        with self.conn.cursor() as cur:
            result = self.manager._import_merge(
                dump, cur, self.conn, {"tables_processed": {}, "errors": []}, "source-instance"
            )
        self.conn.commit()
        return result

    def test_merge_reuses_review_identity_and_preserves_local_decision(self):
        key = str(uuid.uuid4())
        event_key = str(uuid.uuid4())
        dump = f"""
            INSERT INTO ipam_entries (id, network, network_location) VALUES (10, '192.0.2.10', 'A');
            INSERT INTO ipam_dhcp_reviews (id, review_key, reason, evidence, status, ipam_entry_id)
                VALUES (40, '{key}', 'identity_conflict', '{{}}'::jsonb, 'pending', 10);
            INSERT INTO audit_log (id, action, category, target_type, target_id, details)
                VALUES (50, 'dhcp_review_apply', 'ipam', 'dhcp_review', 40,
                        '{{"ipam_entry_id":10,"_dhcp_event_key":"{event_key}","_dhcp_review_key":"{key}"}}'::jsonb);
        """
        self.merge(dump)
        with self.conn.cursor() as cur:
            cur.execute("UPDATE ipam_dhcp_reviews SET status='dismissed' RETURNING id, ipam_entry_id")
            review_id, entry_id = cur.fetchone()
        self.conn.commit()
        self.merge(dump)
        with self.conn.cursor() as cur:
            cur.execute("SELECT id, status FROM ipam_dhcp_reviews")
            self.assertEqual(cur.fetchall(), [(review_id, "dismissed")])
            cur.execute("SELECT target_id, details FROM audit_log ORDER BY id LIMIT 1")
            target_id, details = cur.fetchone()
            self.assertEqual(target_id, review_id)
            self.assertEqual(details["ipam_entry_id"], entry_id)
            cur.execute("SELECT COUNT(*) FROM audit_log")
            self.assertEqual(cur.fetchone()[0], 1)

    def test_merge_enforces_capacity_but_allows_existing_review(self):
        key = str(uuid.uuid4())
        dump = f"""INSERT INTO ipam_dhcp_reviews (id, review_key, reason, evidence)
                   VALUES (1, '{key}', 'identity_conflict', '{{}}'::jsonb);"""
        with patch("db_management.QUEUE_LIMIT", 1):
            self.merge(dump)
            self.merge(dump)
            with self.assertRaises(DhcpReviewCapacityError):
                self.merge(dump.replace(key, str(uuid.uuid4())))

    def test_merge_rejects_keyless_and_does_not_restore_tombstoned_reviews(self):
        key = str(uuid.uuid4())
        with self.assertRaisesRegex(ValueError, "lack stable identities"):
            self.merge("""INSERT INTO ipam_dhcp_reviews (id, reason, evidence)
                          VALUES (1, 'identity_conflict', '{}'::jsonb);""")
        dump = f"""
            INSERT INTO ipam_dhcp_reviews (id, review_key, reason, evidence)
                VALUES (1, '{key}', 'identity_conflict', '{{}}'::jsonb);
            INSERT INTO ipam_dhcp_review_tombstones (id, review_key) VALUES (2, '{key}');
        """
        self.merge(dump)
        with self.conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM ipam_dhcp_reviews")
            self.assertEqual(cur.fetchone()[0], 0)
            cur.execute("SELECT COUNT(*) FROM ipam_dhcp_review_tombstones")
            self.assertEqual(cur.fetchone()[0], 1)

    def test_missing_source_is_not_attached_to_colliding_local_id(self):
        key = str(uuid.uuid4())
        with self.conn.cursor() as cur:
            cur.execute("INSERT INTO external_data_sources (id) VALUES (42)")
        self.conn.commit()
        self.merge(f"""
            INSERT INTO ipam_dhcp_reviews (id, review_key, reason, evidence, data_source_id)
                VALUES (1, '{key}', 'identity_conflict', '{{}}'::jsonb, 42);
        """)
        with self.conn.cursor() as cur:
            cur.execute("SELECT data_source_id FROM ipam_dhcp_reviews")
            self.assertIsNone(cur.fetchone()[0])

    def test_imported_tombstone_does_not_silently_discard_local_review(self):
        key = str(uuid.uuid4())
        self.merge(f"""INSERT INTO ipam_dhcp_reviews (id, review_key, reason, evidence)
                      VALUES (1, '{key}', 'identity_conflict', '{{}}'::jsonb);""")
        with self.assertRaisesRegex(ValueError, "conflicts with a local review"):
            self.merge(f"""INSERT INTO ipam_dhcp_review_tombstones (id, review_key)
                           VALUES (1, '{key}');""")
        self.conn.rollback()
        with self.conn.cursor() as cur:
            cur.execute("SELECT status FROM ipam_dhcp_reviews")
            self.assertEqual(cur.fetchone()[0], 'pending')

    def test_remerged_audit_keeps_unmapped_target_provenance(self):
        event_key = str(uuid.uuid4())
        self.merge(f"""
            INSERT INTO audit_log (id, action, category, target_type, target_id, details)
            VALUES (1, 'dhcp_review_delete', 'ipam', 'dhcp_review', NULL,
                    '{{"source_instance":"original","source_target_id":40,
                       "_dhcp_event_key":"{event_key}"}}'::jsonb);
        """)
        with self.conn.cursor() as cur:
            cur.execute("SELECT target_id, details FROM audit_log")
            target, details = cur.fetchone()
        self.assertIsNone(target)
        self.assertEqual(details["source_instance"], "original")
        self.assertEqual(details["source_target_id"], 40)

    def test_merge_rejects_keyless_review_audit_history(self):
        with self.assertRaisesRegex(ValueError, "lacks a valid stable identity"):
            self.merge("""INSERT INTO audit_log (id, action, category, details)
                          VALUES (1, 'dhcp_review_delete', 'ipam', '{}'::jsonb);""")

    def test_reimport_reconciles_verified_previously_missing_audit_targets(self):
        key, event_key = str(uuid.uuid4()), str(uuid.uuid4())
        audit = f"""INSERT INTO audit_log (id, action, category, target_type, target_id, details)
            VALUES (50, 'dhcp_review_apply', 'ipam', 'dhcp_review', 40,
                    '{{"ipam_entry_id":10,"assigned_analyst_id":42,"_dhcp_event_key":"{event_key}","_dhcp_review_key":"{key}"}}'::jsonb);"""
        self.merge(audit)
        with self.conn.cursor() as cur:
            cur.execute("SELECT target_id, details FROM audit_log")
            target, details = cur.fetchone()
        self.assertIsNone(target)
        self.assertEqual(details["source_target_id"], 40)
        self.assertIsNone(details["assigned_analyst_id"])
        self.assertEqual(details["source_assigned_analyst_id"], 42)
        dump = f"""
            INSERT INTO ipam_entries (id, network, network_location) VALUES (10, '192.0.2.10', 'A');
            INSERT INTO ipam_dhcp_reviews (id, review_key, reason, evidence, status, ipam_entry_id)
                VALUES (40, '{key}', 'identity_conflict', '{{}}'::jsonb, 'pending', 10);
            {audit}
        """
        with self.conn.cursor() as cur:
            self.manager._import_merge(dump, cur, self.conn, {"tables_processed": {}, "errors": []}, "other-instance")
        self.conn.commit()
        with self.conn.cursor() as cur:
            cur.execute("SELECT target_id FROM audit_log")
            self.assertIsNone(cur.fetchone()[0])
        self.merge(dump)
        with self.conn.cursor() as cur:
            cur.execute("SELECT id, ipam_entry_id FROM ipam_dhcp_reviews")
            review_id, entry_id = cur.fetchone()
            cur.execute("SELECT target_id, details FROM audit_log")
            target, details = cur.fetchone()
        self.assertEqual(target, review_id)
        self.assertEqual(details["ipam_entry_id"], entry_id)
        self.assertNotIn("source_target_id", details)
        self.assertNotIn("source_ipam_entry_id", details)


if __name__ == "__main__":
    unittest.main()
