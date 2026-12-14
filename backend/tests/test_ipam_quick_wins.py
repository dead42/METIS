import os
import pathlib
import sys
import unittest
import uuid
from unittest.mock import Mock, patch

import psycopg2
from psycopg2.extras import Json

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from database import DatabaseHandler
from ipam_discovery_service import DiscoveryAgent, EnrichmentAgent


class FakeCursor:
    def __init__(self, rows):
        self._rows = rows
        self.rowcount = len(rows)

    def execute(self, *args, **kwargs):
        return None

    def fetchall(self):
        return self._rows

    def close(self):
        return None


class IpamQuickWinsTests(unittest.TestCase):
    def test_discovery_agent_is_abstract(self):
        with self.assertRaises(TypeError):
            DiscoveryAgent()

    def test_enrichment_agent_is_abstract(self):
        with self.assertRaises(TypeError):
            EnrichmentAgent()

    def test_get_ipam_entry_history_reads_audit_log(self):
        db = DatabaseHandler.__new__(DatabaseHandler)
        fake_rows = [
            {
                "action": "create_ipam_entry",
                "category": "ipam",
                "actor_name": "qa",
                "target_id": 101,
                "created_at": "2026-08-25T10:00:00",
            },
            {
                "action": "update_ipam_entry",
                "category": "ipam",
                "actor_name": "qa",
                "target_id": 101,
                "created_at": "2026-08-25T10:05:00",
            },
        ]

        fake_conn = Mock()
        fake_conn.cursor.return_value = FakeCursor(fake_rows)

        with patch.object(db, "get_connection", return_value=fake_conn), \
             patch.object(db, "return_connection"): 
            history = db.get_ipam_entry_history(101)

        self.assertTrue(history)
        actions = {item.get("action") for item in history}
        self.assertIn("create_ipam_entry", actions)
        self.assertIn("update_ipam_entry", actions)

    def test_discovery_rejects_untrusted_sql_options(self):
        db = DatabaseHandler.__new__(DatabaseHandler)
        db.get_connection = Mock()
        for kwargs in (
            {"sort_by": "ip; DROP TABLE ipam_discoveries"},
            {"sort_dir": "asc; SELECT 1"},
            {"alerts": "0 OR true"},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                db.get_ipam_discoveries(**kwargs)
        db.get_connection.assert_not_called()

    def test_discovery_database_errors_propagate(self):
        db = DatabaseHandler.__new__(DatabaseHandler)
        conn = Mock()
        conn.cursor.return_value.execute.side_effect = RuntimeError("database unavailable")
        db.get_connection = Mock(return_value=conn)
        db.return_connection = Mock()
        with self.assertRaisesRegex(RuntimeError, "database unavailable"):
            db.get_ipam_discoveries()
        conn.cursor.return_value.close.assert_called_once()
        db.return_connection.assert_called_once_with(conn)


@unittest.skipUnless(os.getenv("METIS_TEST_DATABASE_DSN"), "disposable database DSN required")
class ManagedDeviceLocationTests(unittest.TestCase):
    def test_device_location_comes_from_linked_inventory(self):
        dsn = os.environ["METIS_TEST_DATABASE_DSN"]
        schema = "managed_location_" + uuid.uuid4().hex
        conn = psycopg2.connect(dsn)
        conn.autocommit = True
        try:
            with conn.cursor() as cur:
                cur.execute(f'CREATE SCHEMA "{schema}"')
                cur.execute(f'SET search_path TO "{schema}"')
                cur.execute("""
                    CREATE TABLE ipam_entries (id int PRIMARY KEY, network text, system_name text, network_location text);
                    CREATE TABLE ipam_credentials (id int PRIMARY KEY, name text, cred_type text);
                    CREATE TABLE ipam_managed_devices (id int PRIMARY KEY, name text, credential_id int, ipam_entry_id int);
                    INSERT INTO ipam_entries VALUES (1, '192.0.2.1', 'router', 'Branch');
                    INSERT INTO ipam_managed_devices VALUES (1, 'linked', NULL, 1), (2, 'unlinked', NULL, NULL);
                """)
            db = DatabaseHandler.__new__(DatabaseHandler)
            db.get_connection = lambda: psycopg2.connect(dsn, options=f"-c search_path={schema}")
            db.return_connection = lambda connection: connection.close()
            devices = {device["id"]: device for device in db.list_managed_devices()}
            self.assertEqual(devices[1]["ipam_network_location"], "Branch")
            self.assertIsNone(devices[2]["ipam_network_location"])
            self.assertEqual(db.get_managed_device(1)["ipam_network_location"], "Branch")
        finally:
            with conn.cursor() as cur:
                cur.execute(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')
            conn.close()


@unittest.skipUnless(os.getenv("METIS_TEST_DATABASE_DSN"), "disposable database DSN required")
class DiscoveryQueryPostgresTests(unittest.TestCase):
    """Runs only against an explicitly supplied disposable PostgreSQL database."""

    @classmethod
    def setUpClass(cls):
        cls.dsn = os.environ["METIS_TEST_DATABASE_DSN"]
        cls.schema = "discovery_" + uuid.uuid4().hex
        conn = psycopg2.connect(cls.dsn)
        conn.autocommit = True
        cur = conn.cursor()
        cur.execute(f'CREATE SCHEMA "{cls.schema}"')
        cur.execute(f'SET search_path TO "{cls.schema}"')
        cur.execute("""CREATE TABLE ipam_discoveries (
            id integer primary key, ip_address text not null, data_source_id integer,
            data_source_name text, status text, times_seen integer, last_seen timestamp,
            suggested_fields jsonb, enrichment jsonb
        )""")
        fixtures = [
            (1, "10.0.0.2", 1, "Zeek", "pending", 5, "2026-01-03",
             {"system_name": "Alpha"}, {"dns": {"hostnames": ["other", "DNS-Match"]},
              "connection_profile": {"total_connections": 10, "traffic_profile": {"role": "server"}},
              "alerts": {"total_alerts": 2}, "network_inference": {"suggested_network": "10.0.0.0/24"},
              "os_fingerprint": {"os_summary": {"os_version": "Linux"}}}),
            (2, "10.0.0.10", 1, "Sensor", "pending", 5, "2026-01-03",
             {}, {"dhcp": {"hostname": "Bravo"}, "connection_profile": {"total_connections": 0},
                  "alerts": {"total_alerts": 0}, "network_inference": {"suggested_network": "10.0.0.0/24"},
                  "os_fingerprint": {"os_summary": {"os_family": "Windows"}}}),
            (3, "192.0.2.3", 2, "Other", "accepted", 1, None,
             {}, {"dns": {"hostnames": ["Charlie"]}, "alerts": {"total_alerts": 8},
                  "connection_profile": {"total_connections": 2, "traffic_profile": {"role": "client"}},
                  "network_inference": {"suggested_network": "192.0.2.0/24"}}),
            (4, "2001:db8::1", 2, None, "dismissed", 0, None,
             {}, {"dns": {"hostnames": None}, "alerts": {"total_alerts": "bad"},
                  "connection_profile": {"total_connections": "bad"}}),
            (5, "10.0.0.20", 1, "sensor", "pending", 5, "2026-01-03",
             {}, {"dns": {"hostnames": "not-an-array"}}),
        ]
        for row in fixtures:
            cur.execute("INSERT INTO ipam_discoveries VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                        row[:7] + (Json(row[7]), Json(row[8])))
        conn.close()
        cls.db = DatabaseHandler.__new__(DatabaseHandler)
        cls.db.get_connection = lambda: psycopg2.connect(cls.dsn, options=f"-c search_path={cls.schema}")
        cls.db.return_connection = lambda conn: conn.close()

    @classmethod
    def tearDownClass(cls):
        conn = psycopg2.connect(cls.dsn)
        conn.autocommit = True
        conn.cursor().execute(f'DROP SCHEMA "{cls.schema}" CASCADE')
        conn.close()

    def ids(self, **kwargs):
        return [row["id"] for row in self.db.get_ipam_discoveries(**kwargs)["entries"]]

    def test_legacy_cidr_priority_and_pagination(self):
        result = self.db.get_ipam_discoveries("pending", 1, "10.0.0.0/24", 2, 1)
        self.assertEqual([row["id"] for row in result["entries"]], [2, 5])
        self.assertEqual((result["total"], result["limit"], result["offset"]), (3, 2, 1))
        self.assertEqual(self.ids(subnet="2001:db8::/32"), [4])
        empty_page = self.db.get_ipam_discoveries(status="pending", limit=2, offset=99)
        self.assertEqual((empty_page["entries"], empty_page["total"]), ([], 3))

    def test_search_fields_and_literal_text(self):
        for term, expected in (("10.0.0.2", [1, 5]), ("ALPHA", [1]),
                               ("zEeK", [1]), ("dns-match", [1]),
                               ("BRAVO", [2]), ("charlie", [3]),
                               ("%", []), ("' OR true --", [])):
            with self.subTest(term=term):
                self.assertEqual(self.ids(search=term), expected)
        self.assertEqual(self.ids(subnet_text="0.0.0/24"), [1, 2])
        self.assertEqual(self.ids(subnet_text="%"), [])

    def test_combined_filters_and_missing_values(self):
        self.assertEqual(self.ids(status="pending", data_source_id=1, role="server",
                                  alerts="has_alerts", subnet_text="10.0", search="dns"), [1])
        self.assertEqual(self.ids(role="unknown", alerts="no_alerts"), [2, 5, 4])
        self.assertEqual(self.ids(alerts="has_alerts"), [1, 3])
        self.assertEqual(self.ids(subnet="10.0.0.0/24", subnet_text="192.0"), [])

    def test_all_sort_fields_and_stable_pages(self):
        expected = {
            "ip": [2, 1, 5, 3, 4],
            "role": [3, 1, 2, 4, 5],
            "os": [3, 4, 5, 1, 2],
            "name": [4, 5, 1, 2, 3],
            "connections": [4, 3, 2, 5, 1],
            "alerts": [2, 4, 5, 1, 3],
            "subnet": [4, 5, 1, 2, 3],
            "last_seen": [3, 4, 1, 2, 5],
            "status": [3, 4, 1, 2, 5],
        }
        for field, asc in expected.items():
            with self.subTest(field=field):
                self.assertEqual(self.ids(sort_by=field), asc)
                full = self.ids(sort_by=field, sort_dir="desc")
                pages = (self.ids(sort_by=field, sort_dir="desc", limit=2, offset=0) +
                         self.ids(sort_by=field, sort_dir="desc", limit=2, offset=2) +
                         self.ids(sort_by=field, sort_dir="desc", limit=2, offset=4))
                self.assertEqual(full, pages)
                self.assertEqual(set(full), set(asc))

    def test_large_result_is_filtered_before_pagination(self):
        conn = self.db.get_connection()
        try:
            cur = conn.cursor()
            cur.execute("""INSERT INTO ipam_discoveries
                (id, ip_address, data_source_name, status, times_seen)
                SELECT n, '198.51.100.' || n, 'bulk-synthetic', 'pending', 1
                FROM generate_series(100, 1104) n""")
            conn.commit()
            result = self.db.get_ipam_discoveries(search="BULK-SYNTHETIC",
                                                  sort_by="status", limit=10, offset=1000)
            self.assertEqual(result["total"], 1005)
            self.assertEqual([row["id"] for row in result["entries"]], list(range(1100, 1105)))
        finally:
            cur.execute("DELETE FROM ipam_discoveries WHERE id >= 100")
            conn.commit()
            conn.close()

    def test_invalid_cidr_database_error_is_not_empty_success(self):
        with self.assertRaises(psycopg2.Error):
            self.db.get_ipam_discoveries(subnet="not-a-cidr")
        self.assertEqual(self.db.get_ipam_discoveries(limit=0)["total"], 5)


if __name__ == "__main__":
    unittest.main()
