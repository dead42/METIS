"""Acceptance races against an explicitly disposable PostgreSQL database."""
import concurrent.futures
import os
import pathlib
import sys
import time
import unittest
import uuid

import psycopg2

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from database import DatabaseHandler, DiscoveryAcceptanceError
from ipam_discovery_mapping_lock import LOCK_CLASS, LOCK_MAPPING


@unittest.skipUnless(os.getenv("METIS_DISPOSABLE_TEST_DSN"), "requires disposable PostgreSQL")
class AcceptanceTransactions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dsn = os.environ["METIS_DISPOSABLE_TEST_DSN"]
        cls.schema = "accept_test_" + uuid.uuid4().hex
        cls.admin = psycopg2.connect(cls.dsn)
        cls.admin.autocommit = True
        with cls.admin.cursor() as cur:
            cur.execute(f'CREATE SCHEMA "{cls.schema}"')
            cur.execute(f'SET search_path TO "{cls.schema}"')
            cur.execute("""
                CREATE TABLE external_data_sources (id serial PRIMARY KEY);
                CREATE TABLE ipam_locations (id serial PRIMARY KEY, name text NOT NULL UNIQUE);
                CREATE TABLE ipam_entries (
                    id serial PRIMARY KEY, network text NOT NULL, network_location text NOT NULL,
                    system_name text, vlan int, interface text, device_type text, os text,
                    description text, has_elastic boolean, has_hx boolean, has_sysmon boolean,
                    has_vuln_scan boolean, has_ktc boolean, comments jsonb, criticality text,
                    security_zone text, mac_address text, entry_origin text, origin_metadata jsonb,
                    UNIQUE(network, network_location));
                CREATE TABLE ipam_discoveries (
                    id serial PRIMARY KEY, ip_address text NOT NULL, data_source_id int,
                    data_source_name text, first_seen timestamp, last_seen timestamp,
                    times_seen int DEFAULT 1, suggested_fields jsonb DEFAULT '{}',
                    enrichment jsonb DEFAULT '{}', status text DEFAULT 'pending',
                    accepted_by text, accepted_at timestamp, accepted_network_location text,
                    dismissed_by text, dismissed_at timestamp, dismiss_reason text,
                    location_status text NOT NULL DEFAULT 'unverified', network_location text,
                    updated_at timestamp DEFAULT now(), UNIQUE(ip_address, data_source_id));
                INSERT INTO external_data_sources DEFAULT VALUES;
                INSERT INTO ipam_locations (name) VALUES ('A'), ('B');""")
            migrations = pathlib.Path(__file__).resolve().parents[1] / "migrations"
            for name in ("0011_ipam_discovery_location_mappings.sql",
                         "0012_ipam_discovery_mapping_lock.sql",
                         "0014_ipam_discovery_review_version.sql"):
                cur.execute((migrations / name).read_text(encoding="utf-8"))
        cls.db = DatabaseHandler.__new__(DatabaseHandler)
        cls.db.get_connection = lambda: cls.connect()
        cls.db.return_connection = lambda conn: conn.close()

    @classmethod
    def connect(cls):
        return psycopg2.connect(cls.dsn, options=f"-c search_path={cls.schema}")

    @classmethod
    def tearDownClass(cls):
        with cls.admin.cursor() as cur:
            cur.execute(f'DROP SCHEMA "{cls.schema}" CASCADE')
        cls.admin.close()

    def setUp(self):
        with self.admin.cursor() as cur:
            cur.execute("TRUNCATE ipam_discoveries, ipam_entries, ipam_discovery_location_mappings RESTART IDENTITY")
            cur.execute("""INSERT INTO ipam_discovery_location_mappings
                (data_source_id, subnet, network_location) VALUES (1, '192.0.2.0/24', 'A')""")
            cur.execute("""INSERT INTO ipam_discoveries
                (ip_address, data_source_id, data_source_name, location_status, network_location,
                 suggested_fields) VALUES ('192.0.2.5', 1, 'synthetic', 'mapped', 'A',
                 '{"network_location":"A"}') RETURNING id, review_version""")
            self.did, self.version = cur.fetchone()

    def row(self):
        return self.db.get_ipam_discovery_by_id(self.did)

    def entries(self):
        with self.admin.cursor() as cur:
            cur.execute("SELECT id, network, network_location, comments FROM ipam_entries ORDER BY id")
            return cur.fetchall()

    def accept(self, bulk=False, version=None, location="A"):
        return self.db.accept_ipam_discovery(self.did, self.version if version is None else version,
                                             "Synthetic Analyst", {"network_location": location}, bulk=bulk)

    def wait_for_acceptance_guard(self):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            with self.connect() as conn, conn.cursor() as cur:
                cur.execute("""SELECT EXISTS (SELECT 1 FROM pg_locks
                    WHERE locktype = 'advisory' AND database = (SELECT oid FROM pg_database WHERE datname=current_database())
                    AND classid = %s AND objid = %s AND objsubid = 2 AND mode = 'ShareLock' AND granted)""",
                    (LOCK_CLASS, LOCK_MAPPING))
                if cur.fetchone()[0]:
                    return
            time.sleep(.02)
        self.fail("acceptance did not acquire the mapping lock")

    def test_mapping_invalidation_rejects_stale_explicit_single_bulk_and_existing(self):
        with self.admin.cursor() as cur:
            cur.execute("""INSERT INTO ipam_entries (network, network_location, mac_address)
                VALUES ('192.0.2.5', 'A', '02:00:00:00:00:01')""")
            cur.execute("""UPDATE ipam_discoveries SET enrichment =
                '{"dhcp":{"mac_address":"02:00:00:00:00:01"}}'::jsonb WHERE id=%s""", (self.did,))
        version = self.row()['review_version']
        with self.admin.cursor() as cur:
            cur.execute("DELETE FROM ipam_discovery_location_mappings")
        for bulk in (False, True):
            with self.subTest(bulk=bulk), self.assertRaises(DiscoveryAcceptanceError) as err:
                self.accept(bulk=bulk, version=version)
            self.assertEqual(err.exception.code, 'stale_review')
        self.assertEqual(self.row()['status'], 'pending')
        self.assertEqual(len(self.entries()), 1)

    def test_existing_entry_link_is_transactional_and_same_location(self):
        with self.admin.cursor() as cur:
            cur.execute("INSERT INTO ipam_entries (network, network_location) VALUES ('192.0.2.5', 'A') RETURNING id")
            existing_id = cur.fetchone()[0]
        result = self.accept()
        self.assertEqual(result['ipam_entry_id'], existing_id)
        self.assertTrue(result['already_existed'])
        self.assertEqual(self.row()['status'], 'accepted')
        with self.assertRaises(DiscoveryAcceptanceError) as err:
            self.accept()
        self.assertEqual(err.exception.code, 'stale_review')

    def test_created_entry_keeps_original_provenance_not_analyst_override(self):
        with self.admin.cursor() as cur:
            cur.execute("""UPDATE ipam_discoveries SET
                suggested_fields='{"system_name":"observed"}'::jsonb,
                enrichment='{"suggestion_provenance":{"version":1,"fields":{
                    "system_name":{"value":"observed","agents":["dns"],"observed_at":null,"confidence":null},
                    "os":{"value":"stale","agents":["os_fingerprint"]}
                }}}'::jsonb WHERE id=%s""", (self.did,))
        version = self.row()['review_version']
        result = self.db.accept_ipam_discovery(
            self.did, version, "Synthetic Analyst", {"network_location": "A", "system_name": "reviewed"})
        with self.admin.cursor() as cur:
            cur.execute("SELECT system_name, origin_metadata FROM ipam_entries WHERE id=%s", (result["ipam_entry_id"],))
            name, metadata = cur.fetchone()
        self.assertEqual(name, "reviewed")
        provenance = metadata["suggestion_provenance"]["fields"]
        self.assertEqual(provenance["system_name"]["value"], "observed")
        self.assertEqual(provenance["system_name"]["agents"], ["dns"])
        self.assertEqual(metadata["accepted_values_at_creation"]["system_name"], "reviewed")
        self.assertNotIn("os", provenance)

    def test_existing_mac_link_and_bulk_duplicate_handling(self):
        with self.admin.cursor() as cur:
            cur.execute("""INSERT INTO ipam_entries (network, network_location, mac_address)
                VALUES ('192.0.2.9', 'A', '02:00:00:00:00:01') RETURNING id""")
            existing_id = cur.fetchone()[0]
            cur.execute("""UPDATE ipam_discoveries SET enrichment =
                '{"dhcp":{"mac_address":"02:00:00:00:00:01"}}'::jsonb WHERE id=%s""", (self.did,))
        version = self.row()['review_version']
        with self.assertRaises(DiscoveryAcceptanceError) as err:
            self.accept(bulk=True, version=version)
        self.assertEqual(err.exception.code, 'duplicate_mac')
        result = self.accept(version=version)
        self.assertEqual(result['ipam_entry_id'], existing_id)
        self.assertEqual(result['message'], 'Discovery linked to existing IPAM entry (same MAC)')

    def test_changed_status_never_links_existing_entry(self):
        with self.admin.cursor() as cur:
            cur.execute("INSERT INTO ipam_entries (network, network_location) VALUES ('192.0.2.5', 'A')")
        blocker = self.connect()
        try:
            with blocker.cursor() as cur:
                cur.execute("SELECT id FROM ipam_discoveries WHERE id=%s FOR UPDATE", (self.did,))
                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                    job = pool.submit(self.accept)
                    try:
                        self.wait_for_acceptance_guard()
                        cur.execute("UPDATE ipam_discoveries SET status='dismissed' WHERE id=%s", (self.did,))
                        blocker.commit()
                    finally:
                        blocker.rollback()
                    with self.assertRaises(DiscoveryAcceptanceError) as err:
                        job.result(timeout=5)
            self.assertEqual(err.exception.code, 'stale_review')
            self.assertEqual(self.row()['status'], 'dismissed')
            self.assertEqual(len(self.entries()), 1)
        finally:
            blocker.close()

    def test_two_concurrent_accepts_have_one_winner(self):
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            jobs = [pool.submit(self.accept) for _ in range(2)]
            outcomes = []
            for job in jobs:
                try:
                    outcomes.append(job.result(timeout=5))
                except DiscoveryAcceptanceError as exc:
                    outcomes.append(exc)
        self.assertEqual(sum(isinstance(x, dict) for x in outcomes), 1)
        self.assertEqual([x.code for x in outcomes if isinstance(x, DiscoveryAcceptanceError)], ['stale_review'])
        entries = self.entries()
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0][3][0]['analyst'], 'Synthetic Analyst')
        self.assertEqual(self.row()['accepted_by'], 'Synthetic Analyst')
        # A concurrent dismissal cannot overwrite the completed acceptance.
        self.assertFalse(self.db.update_discovery_status(self.did, 'dismissed', analyst_name='Other Analyst'))
        self.assertEqual(self.row()['status'], 'accepted')

    def test_status_change_while_waiting_cannot_be_accepted(self):
        blocker = self.connect()
        try:
            with blocker.cursor() as cur:
                cur.execute("SELECT id FROM ipam_discoveries WHERE id=%s FOR UPDATE", (self.did,))
                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                    job = pool.submit(self.accept, True)
                    try:
                        self.wait_for_acceptance_guard()
                        cur.execute("UPDATE ipam_discoveries SET status='dismissed' WHERE id=%s", (self.did,))
                        blocker.commit()
                    finally:
                        blocker.rollback()
                    with self.assertRaises(DiscoveryAcceptanceError) as err:
                        job.result(timeout=5)
            self.assertEqual(err.exception.code, 'stale_review')
            self.assertEqual(self.row()['status'], 'dismissed')
            self.assertEqual(self.entries(), [])
        finally:
            blocker.close()

    def test_mapping_cannot_change_during_guarded_acceptance(self):
        blocker = self.connect()
        try:
            with blocker.cursor() as cur:
                cur.execute("SELECT id FROM ipam_discoveries WHERE id=%s FOR UPDATE", (self.did,))
                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                    job = pool.submit(self.accept)
                    try:
                        self.wait_for_acceptance_guard()
                        with self.assertRaises(psycopg2.errors.LockNotAvailable):
                            with self.admin.cursor() as other:
                                other.execute("DELETE FROM ipam_discovery_location_mappings")
                        blocker.commit()
                    finally:
                        blocker.rollback()
                    self.assertIn('ipam_entry_id', job.result(timeout=5))
            self.assertEqual(self.row()['status'], 'accepted')
        finally:
            blocker.close()

    def test_status_write_failure_rolls_back_created_entry(self):
        with self.admin.cursor() as cur:
            cur.execute("""CREATE FUNCTION reject_accept() RETURNS trigger AS $$
                BEGIN IF NEW.status='accepted' THEN RAISE EXCEPTION 'synthetic failure'; END IF;
                RETURN NEW; END; $$ LANGUAGE plpgsql;
                CREATE TRIGGER reject_accept BEFORE UPDATE ON ipam_discoveries
                FOR EACH ROW EXECUTE FUNCTION reject_accept()""")
        try:
            with self.assertRaises(psycopg2.Error):
                self.accept()
            self.assertEqual(self.entries(), [])
            self.assertEqual(self.row()['status'], 'pending')
        finally:
            with self.admin.cursor() as cur:
                cur.execute("DROP TRIGGER reject_accept ON ipam_discoveries; DROP FUNCTION reject_accept()")

    def test_unverified_requires_explicit_location(self):
        with self.admin.cursor() as cur:
            cur.execute("DELETE FROM ipam_discovery_location_mappings")
        version = self.row()['review_version']
        with self.assertRaises(DiscoveryAcceptanceError) as err:
            self.db.accept_ipam_discovery(self.did, version, 'Analyst', {})
        self.assertEqual(err.exception.code, 'location_required')
        self.assertEqual(self.accept(version=version, location='B')['discovery_id'], self.did)


if __name__ == "__main__":
    unittest.main()
