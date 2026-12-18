"""Active scan identity transactions; PostgreSQL tests require an isolated DSN."""
import os
import concurrent.futures
import pathlib
import sys
import threading
import time
import unittest
import uuid
from unittest.mock import Mock, patch

import psycopg2
from psycopg2.extras import RealDictCursor

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from database import DatabaseHandler, ScanReviewStateError
from ipam_advanced_service import IPAMAdvancedService
from ipam_scan_snapshot import scan_inventory_snapshot


class ScanServiceTests(unittest.TestCase):
    def test_target_resolution_captures_inventory_before_probing(self):
        service = IPAMAdvancedService.__new__(IPAMAdvancedService)
        service.db = Mock()
        entry = {"id": 1, "network": "192.0.2.1", "network_location": "A",
                 "mac_address": "02:00:00:00:00:01", "system_name": "Before",
                 "device_type": None, "os": None, "description": None,
                 "criticality": "medium", "security_zone": "internal"}
        service.db.get_ipam_entry.return_value = entry
        service.db.get_all_ipam_entries.return_value = {"entries": [entry]}
        service.db.get_do_not_scan_entry_ids.return_value = []
        service.db.get_do_not_scan_networks.return_value = []
        for scope_type, scope in (
            ("device", {"ipam_entry_id": 1}), ("device_set", {"include_device_ids": [1]}),
            ("device_type", {"device_type": "Switch"}), ("subnet", {"subnet_cidr": "192.0.2.1/32"}),
        ):
            with self.subTest(scope=scope_type):
                targets = service._resolve_scan_targets({"scope_type": scope_type, "scope_json": scope})
                self.assertEqual(targets[0]["inventory_snapshot"]["system_name"], "Before")
                self.assertIsNot(targets[0]["inventory_snapshot"], entry)

    def test_udp_only_scan_passes_observed_mac_to_result(self):
        service = IPAMAdvancedService.__new__(IPAMAdvancedService)
        service.db = Mock()
        service.db.get_scan_job.return_value = {"status": "queued"}
        service.db.update_scan_job.return_value = True
        service.db.create_scan_result.return_value = 7
        service.db.record_scan_telemetry.return_value = True
        service._resolve_scan_targets = Mock(return_value=[{"ip": "192.0.2.1", "ipam_entry_id": 1}])
        service._resolve_probe_ports = Mock(return_value=[])
        service._infer_identity = Mock(return_value=({}, False, False, False))
        observed = {"source": "netbios_nbstat", "trust": "unauthenticated_corroborative",
                    "mac_address": "02:00:00:00:00:01",
                    "observed_at": "2025-01-01T00:00:00Z"}
        service._probe_udp_service = Mock(side_effect=lambda fn, *args:
                                         {"mac_observation": observed} if fn.__name__ == "_probe_netbios" else {})
        profile = {"scope_type": "device", "methods_json": {
            "tcp_probe": False, "snmp_probe": False, "dns_probe": False, "tls_probe": False,
            "udp_probe": True, "http_fingerprint": False}}
        with patch("ipam_advanced_service.evidence_for_probe", return_value={"confidence": 0, "evidence": {}}):
            self.assertTrue(service.execute_scan_job(1, adhoc_profile=profile))
        args = service.db.create_scan_result.call_args.kwargs
        self.assertEqual(args["result_json"]["mac_observation"], observed)
        self.assertEqual(args["review_status"], "pending_review")
        self.assertEqual(service._infer_identity.call_args.args[5], {})

    def test_protected_inventory_lookup_failure_stops_scan(self):
        service = IPAMAdvancedService.__new__(IPAMAdvancedService)
        service.db = Mock()
        service.db.get_do_not_scan_entry_ids.return_value = []
        service.db.get_do_not_scan_networks.side_effect = RuntimeError("unavailable")
        with self.assertRaisesRegex(RuntimeError, "protected scan targets"):
            service._filter_protected_targets([{"ip": "192.0.2.1", "ipam_entry_id": None}])

    def test_device_pull_conflict_queue_failure_propagates(self):
        service = IPAMAdvancedService.__new__(IPAMAdvancedService)
        service.db = Mock()
        service._resolve_device_entry_id = Mock(return_value=None)
        service.db.batch_update_ipam_mac_addresses.side_effect = RuntimeError("review queue failed")
        with self.assertRaisesRegex(RuntimeError, "review queue failed"):
            service.apply_parsed_device_config(
                {"id": 1, "platform": "synthetic"},
                {"arp": [{"ip": "192.0.2.1", "mac": "02:00:00:00:00:01"}]})

    def test_approval_propagates_database_failure(self):
        service = IPAMAdvancedService.__new__(IPAMAdvancedService)
        service.db = Mock()
        service.db.approve_scan_result_identity.side_effect = RuntimeError("write failed")
        with self.assertRaisesRegex(RuntimeError, "write failed"):
            service.approve_scan_result(1, reviewed_by="Reviewer")

    def test_scan_reports_result_write_failure(self):
        service = IPAMAdvancedService.__new__(IPAMAdvancedService)
        service.db = Mock()
        service.db.get_scan_job.return_value = {"status": "queued"}
        service.db.update_scan_job.return_value = True
        service.db.create_scan_result.return_value = None
        service._resolve_scan_targets = Mock(return_value=[{"ip": "192.0.2.1", "ipam_entry_id": 1}])
        service._resolve_probe_ports = Mock(return_value=[])
        service._infer_identity = Mock(return_value=({}, False, False, False))
        profile = {"scope_type": "device", "methods_json": {
            "tcp_probe": False, "snmp_probe": False, "dns_probe": False,
            "tls_probe": False, "udp_probe": False, "http_fingerprint": False,
        }}
        with patch("ipam_advanced_service.evidence_for_probe", return_value={"confidence": 0, "evidence": {}}):
            self.assertFalse(service.execute_scan_job(1, adhoc_profile=profile))
        self.assertEqual(service.db.update_scan_job.call_args.kwargs["status"], "failed")
        service.db.record_scan_telemetry.assert_not_called()


@unittest.skipUnless(os.environ.get("METIS_DISPOSABLE_TEST_DSN"),
                     "requires explicitly configured disposable PostgreSQL database")
class ScanIdentityPostgresTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dsn = os.environ["METIS_DISPOSABLE_TEST_DSN"]
        cls.schema = "scan_test_" + uuid.uuid4().hex
        conn = psycopg2.connect(cls.dsn)
        conn.autocommit = True
        with conn.cursor() as cur:
            cur.execute(f'CREATE SCHEMA "{cls.schema}"')
            cur.execute(f'SET search_path TO "{cls.schema}"')
            cur.execute("""
                CREATE TABLE ipam_entries (
                    id integer PRIMARY KEY, network text, network_location text, system_name text, device_type text, os text,
                    description text, mac_address text, criticality text, security_zone text,
                    comments jsonb DEFAULT '[]', updated_by text, updated_at timestamp
                );
                CREATE TABLE audit_log (id serial PRIMARY KEY, action text, category text, actor_name text,
                    target_type text, target_id integer, details jsonb);
                CREATE TABLE ipam_scan_results (
                    id serial PRIMARY KEY, job_id integer, ipam_entry_id integer REFERENCES ipam_entries,
                    ip text, method text CHECK (method <> 'fail'), result_json jsonb,
                    raw_json jsonb, confidence double precision, evidence_json jsonb,
                    review_status text CHECK (review_status <> 'reject_approval'),
                    applied_at timestamp, reviewed_by text
                );
                CREATE FUNCTION ipam_discovery_mapping_contains(address_text text, prefix cidr)
                RETURNS boolean AS $$
                BEGIN RETURN address_text::inet <<= prefix;
                EXCEPTION WHEN invalid_text_representation THEN RETURN false;
                END; $$ LANGUAGE plpgsql IMMUTABLE STRICT;
            """)
            migration = pathlib.Path(__file__).resolve().parents[1] / "migrations" / "0018_ipam_asset_freshness.sql"
            cur.execute(migration.read_text(encoding="utf-8"))
        conn.close()

    @classmethod
    def tearDownClass(cls):
        conn = psycopg2.connect(cls.dsn)
        conn.autocommit = True
        with conn.cursor() as cur:
            cur.execute(f'DROP SCHEMA "{cls.schema}" CASCADE')
        conn.close()

    def connect(self):
        return psycopg2.connect(self.dsn, options=f"-c search_path={self.schema}")

    def setUp(self):
        self.db = DatabaseHandler.__new__(DatabaseHandler)
        self.db.get_connection = self.connect
        self.db.return_connection = lambda conn: conn.close()
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute("TRUNCATE ipam_scan_results, ipam_entries, audit_log RESTART IDENTITY CASCADE")
                cur.execute("""INSERT INTO ipam_entries (id, network, network_location, system_name, description)
                               VALUES (1, '192.0.2.1', 'A', 'Analyst', '  ')""")

    def auto(self, identity, method="dns"):
        return self.db.create_auto_applied_scan_result(
            job_id=1, method=method, ipam_entry_id=1, ip="192.0.2.1",
            result_json={"identity_candidate": identity, "inventory_snapshot": self.snapshot()},
            raw_json={}, confidence=.9, evidence_json={},
        )

    def snapshot(self):
        with self.connect() as conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("""SELECT id, network, network_location, mac_address, system_name,
                                  device_type, os, description, criticality, security_zone
                           FROM ipam_entries WHERE id=1""")
            return scan_inventory_snapshot(dict(cur.fetchone()))

    def fetch(self):
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT system_name, os, description, comments FROM ipam_entries WHERE id=1")
                entry = cur.fetchone()
                cur.execute("SELECT review_status, applied_at, reviewed_by FROM ipam_scan_results ORDER BY id")
                return entry, cur.fetchall()

    def scan_with_mac(self, mac="02:00:00:00:00:01",
                      observed_at="2025-01-01T00:00:00Z", identity=None, auto=False,
                      status="pending_review"):
        payload = {"identity_candidate": identity or {}, "inventory_snapshot": self.snapshot(), "mac_observation": {
            "source": "netbios_nbstat", "trust": "unauthenticated_corroborative",
            "mac_address": mac, "observed_at": observed_at}}
        kwargs = dict(job_id=1, method="netbios", ipam_entry_id=1, ip="192.0.2.1",
                      result_json=payload, raw_json={"netbios": {"mac_observation": payload["mac_observation"]}},
                      confidence=.9, evidence_json={})
        if auto:
            return self.db.create_auto_applied_scan_result(**kwargs)
        return self.db.create_scan_result(**kwargs, review_status=status)

    def observation_times(self):
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT first_observed_at, last_observed_at FROM ipam_entries WHERE id=1")
            return cur.fetchone()

    def set_inventory_mac(self, mac):
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("UPDATE ipam_entries SET mac_address=%s WHERE id=1", (mac,))

    def test_matching_response_records_and_preserves_out_of_order_times(self):
        self.set_inventory_mac("02-00-00-00-00-01")
        self.scan_with_mac(observed_at="2025-06-01T00:00:00Z")
        self.scan_with_mac(observed_at="2025-01-01T00:00:00Z", auto=True)
        first, last = self.observation_times()
        self.assertEqual(first.isoformat(), "2025-01-01T00:00:00+00:00")
        self.assertEqual(last.isoformat(), "2025-06-01T00:00:00+00:00")
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT details FROM audit_log WHERE action='active_scan_observation_update' ORDER BY id")
            history = cur.fetchall()
            self.assertEqual(len(history), 2)
            self.assertEqual(history[0][0]["source"], "netbios_nbstat")
            self.assertEqual(history[0][0]["trust"], "unauthenticated_corroborative")
            self.assertEqual(history[0][0]["network_location"], "A")

    def test_scan_service_records_matching_response_in_same_database(self):
        self.set_inventory_mac("02:00:00:00:00:01")
        service = IPAMAdvancedService.__new__(IPAMAdvancedService)
        service.db = self.db
        service._resolve_scan_targets = Mock(return_value=[{
            "ip": "192.0.2.1", "ipam_entry_id": 1, "inventory_snapshot": self.snapshot()}])
        service._resolve_probe_ports = Mock(return_value=[])
        observed = {"source": "netbios_nbstat", "trust": "unauthenticated_corroborative",
                    "mac_address": "02:00:00:00:00:01",
                    "observed_at": "2025-03-01T00:00:00Z"}
        service._probe_udp_service = Mock(side_effect=lambda fn, *args:
                                         {"mac_observation": observed} if fn.__name__ == "_probe_netbios" else {})
        profile = {"scope_type": "device", "methods_json": {
            "tcp_probe": False, "snmp_probe": False, "dns_probe": False, "tls_probe": False,
            "udp_probe": True, "http_fingerprint": False}}
        with patch.object(self.db, "get_scan_job", return_value={"status": "queued"}), \
             patch.object(self.db, "update_scan_job", return_value=True), \
             patch.object(self.db, "record_scan_telemetry", return_value=True), \
             patch("ipam_advanced_service.evidence_for_probe", return_value={"confidence": 0, "evidence": {}}):
            self.assertTrue(service.execute_scan_job(1, adhoc_profile=profile))
        first, last = self.observation_times()
        self.assertEqual(first.isoformat(), "2025-03-01T00:00:00+00:00")
        self.assertEqual(first, last)
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT review_status, result_json FROM ipam_scan_results")
            status, result = cur.fetchone()
        self.assertEqual(status, "pending_review")
        self.assertEqual(result["mac_observation"], observed)

    def test_unknown_invalid_and_silent_observations_do_not_refresh(self):
        self.set_inventory_mac("02:00:00:00:00:01")
        for value in (None, "", "2025-01-01T00:00:00", "bad", "2999-01-01T00:00:00Z"):
            self.scan_with_mac(observed_at=value)
        self.scan_with_mac(status="no_signal")
        self.db.create_scan_result(job_id=1, method="tcp", ipam_entry_id=1, ip="192.0.2.1",
                                   result_json={}, review_status="no_signal")
        # A proposed MAC without the matching raw NetBIOS response is not evidence.
        self.db.create_scan_result(job_id=1, method="tcp", ipam_entry_id=1, ip="192.0.2.1",
                                   result_json={"mac_observation": {
                                       "source": "netbios_nbstat", "trust": "unauthenticated_corroborative",
                                       "mac_address": "02:00:00:00:00:01",
                                       "observed_at": "2025-01-01T00:00:00Z"}},
                                   raw_json={}, review_status="pending_review")
        self.assertEqual(self.observation_times(), (None, None))

    def test_conflict_and_ambiguous_location_remain_pending_without_refresh(self):
        self.set_inventory_mac("02:00:00:00:00:01")
        result_id, status = self.scan_with_mac(mac="02:00:00:00:00:02", auto=True,
                                               identity={"os": "Linux"})
        self.assertEqual(status, "pending_review")
        self.assertEqual(self.fetch()[0][1], None)
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT result_json FROM ipam_scan_results WHERE id=%s", (result_id,))
            self.assertEqual(cur.fetchone()[0]["mac_observation_review_reason"], "ip_mac_conflict")
            cur.execute("""INSERT INTO ipam_entries (id, network, network_location, mac_address)
                           VALUES (2, '192.0.2.1/32', 'B', '02:00:00:00:00:01')""")
        result_id, status = self.scan_with_mac(auto=True)
        self.assertEqual(status, "pending_review")
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT result_json FROM ipam_scan_results WHERE id=%s", (result_id,))
            self.assertEqual(cur.fetchone()[0]["mac_observation_review_reason"], "ambiguous_inventory")
        self.assertEqual(self.observation_times(), (None, None))

    def test_mac_conflicts_cannot_be_approved_and_can_be_dismissed(self):
        self.set_inventory_mac("02:00:00:00:00:01")
        for identity in ({}, {"os": "Linux"}):
            with self.subTest(identity=identity):
                result_id = self.scan_with_mac(mac="02:00:00:00:00:02", identity=identity)
                with self.assertRaisesRegex(ScanReviewStateError, "no supported approval resolution"):
                    self.db.approve_scan_result_identity(result_id, "Reviewer")
                service = IPAMAdvancedService.__new__(IPAMAdvancedService)
                service.db = self.db
                self.assertEqual(service.batch_review_scan_results([result_id], "approve", "Reviewer")["failed"],
                                 [result_id])
                self.assertEqual(self.observation_times(), (None, None))
                self.assertEqual(self.fetch()[0][1], None)
                self.assertEqual(self.fetch()[1][-1][0], "pending_review")
                self.assertTrue(self.db.reject_scan_result_identity(result_id, "Reviewer"))

    def test_mac_only_match_cannot_be_misrepresented_as_approved(self):
        self.set_inventory_mac("02:00:00:00:00:01")
        result_id = self.scan_with_mac()
        with self.assertRaisesRegex(ScanReviewStateError, "No supported identity resolution"):
            self.db.approve_scan_result_identity(result_id, "Reviewer")
        self.assertTrue(self.db.reject_scan_result_identity(result_id, "Reviewer"))

    def test_candidate_mac_conflict_cannot_be_approved_by_omitting_mac(self):
        self.set_inventory_mac("02:00:00:00:00:01")
        result_id, status = self.auto({"mac_address": "02:00:00:00:00:02", "os": "Linux"})
        self.assertEqual(status, "pending_review")
        with self.assertRaisesRegex(ScanReviewStateError, "MAC identity conflict"):
            self.db.approve_scan_result_identity(result_id, "Reviewer", {"os": "Linux"})
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT mac_address, os FROM ipam_entries WHERE id=1")
            self.assertEqual(cur.fetchone(), ("02:00:00:00:00:01", None))
        self.assertTrue(self.db.reject_scan_result_identity(result_id, "Reviewer"))

    def test_review_override_cannot_introduce_a_mac_conflict(self):
        self.set_inventory_mac("02:00:00:00:00:01")
        result_id, status = self.auto({"mac_address": "02:00:00:00:00:01", "system_name": "Scanned"})
        self.assertEqual(status, "pending_review")
        with self.assertRaisesRegex(ScanReviewStateError, "MAC identity conflict"):
            self.db.approve_scan_result_identity(result_id, "Reviewer", {"mac_address": "02:00:00:00:00:02"})
        self.assertTrue(self.db.reject_scan_result_identity(result_id, "Reviewer"))

    def test_review_revalidates_all_snapshot_fields_and_target(self):
        fields = {
            "network": "192.0.2.2", "network_location": "B",
            "mac_address": "02:00:00:00:00:02", "system_name": "New analyst name",
            "device_type": "Switch", "os": "New OS", "description": "New description",
            "criticality": "high", "security_zone": "dmz",
        }
        for field, value in fields.items():
            with self.subTest(field=field):
                with self.connect() as conn, conn.cursor() as cur:
                    cur.execute("TRUNCATE ipam_scan_results, ipam_entries, audit_log RESTART IDENTITY CASCADE")
                    cur.execute("""INSERT INTO ipam_entries (id, network, network_location, system_name, description)
                                   VALUES (1, '192.0.2.1', 'A', 'Analyst', '  ')""")
                result_id, _ = self.auto({"system_name": "Scanned"})
                with self.connect() as conn, conn.cursor() as cur:
                    cur.execute(f"UPDATE ipam_entries SET {field}=%s WHERE id=1", (value,))
                with self.assertRaisesRegex(ScanReviewStateError, "stale or unavailable"):
                    self.db.approve_scan_result_identity(result_id, "Reviewer")
                self.assertEqual(self.fetch()[1][0][0], "pending_review")
                self.assertTrue(self.db.reject_scan_result_identity(result_id, "Reviewer"))

    def test_review_rejects_new_overlapping_host_and_legacy_missing_snapshot(self):
        result_id, _ = self.auto({"system_name": "Scanned"})
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("""INSERT INTO ipam_entries (id, network, network_location)
                           VALUES (2, '192.0.2.1/32', 'B')""")
        with self.assertRaises(ScanReviewStateError):
            self.db.approve_scan_result_identity(result_id, "Reviewer")
        self.assertTrue(self.db.reject_scan_result_identity(result_id, "Reviewer"))
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("DELETE FROM ipam_entries WHERE id=2")
            cur.execute("""INSERT INTO ipam_scan_results (job_id, ipam_entry_id, ip, method, result_json, review_status)
                           VALUES (1, 1, '192.0.2.1', 'dns', '{"identity_candidate":{"system_name":"Old"}}',
                                   'pending_review') RETURNING id""")
            old_id = cur.fetchone()[0]
        with self.assertRaisesRegex(ScanReviewStateError, "stale or unavailable"):
            self.db.approve_scan_result_identity(old_id, "Reviewer")
        self.assertTrue(self.db.reject_scan_result_identity(old_id, "Reviewer"))

    def test_changed_during_probe_cannot_auto_apply_or_later_approve(self):
        snapshot = self.snapshot()
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("UPDATE ipam_entries SET system_name='Changed during probe' WHERE id=1")
        result_id, status = self.db.create_auto_applied_scan_result(
            job_id=1, method="dns", ipam_entry_id=1, ip="192.0.2.1",
            result_json={"identity_candidate": {"os": "Linux"}, "inventory_snapshot": snapshot},
            raw_json={}, confidence=.9, evidence_json={})
        self.assertEqual(status, "pending_review")
        self.assertIsNone(self.fetch()[0][1])
        with self.assertRaises(ScanReviewStateError):
            self.db.approve_scan_result_identity(result_id, "Reviewer")

    def test_approval_waits_for_concurrent_edit_then_rejects_stale_snapshot(self):
        result_id, _ = self.auto({"system_name": "Scanned"})
        analyst = self.connect()
        cur = analyst.cursor()
        cur.execute("UPDATE ipam_entries SET system_name='Concurrent change' WHERE id=1")
        started = threading.Event()
        finished = threading.Event()
        outcome = []
        def approve():
            started.set()
            try:
                self.db.approve_scan_result_identity(result_id, "Reviewer")
                outcome.append("approved")
            except ScanReviewStateError:
                outcome.append("stale")
            finally:
                finished.set()
        worker = threading.Thread(target=approve)
        worker.start()
        try:
            self.assertTrue(started.wait(2))
            time.sleep(.2)
            self.assertFalse(finished.is_set())
        finally:
            analyst.commit()
            cur.close()
            analyst.close()
            worker.join(5)
        self.assertEqual(outcome, ["stale"])
        self.assertEqual(self.fetch()[0][0], "Concurrent change")
        self.assertEqual(self.fetch()[1][0][0], "pending_review")

    def test_missing_mac_and_other_identity_conflict_do_not_refresh(self):
        self.scan_with_mac()
        self.assertEqual(self.observation_times(), (None, None))
        self.set_inventory_mac("02:00:00:00:00:01")
        self.scan_with_mac(identity={"system_name": "Different"})
        self.assertEqual(self.observation_times(), (None, None))

    def test_freshness_and_scan_result_rollback_when_audit_fails(self):
        self.set_inventory_mac("02:00:00:00:00:01")
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("""CREATE FUNCTION reject_scan_audit() RETURNS trigger AS $$
                BEGIN RAISE EXCEPTION 'injected'; END; $$ LANGUAGE plpgsql;
                CREATE TRIGGER reject_scan_audit BEFORE INSERT ON audit_log
                FOR EACH ROW EXECUTE FUNCTION reject_scan_audit()""")
        try:
            with self.assertRaises(psycopg2.Error):
                self.scan_with_mac(auto=True)
            self.assertIsNone(self.scan_with_mac())
            self.assertEqual(self.observation_times(), (None, None))
            self.assertEqual(self.fetch()[1], [])
        finally:
            with self.connect() as conn, conn.cursor() as cur:
                cur.execute("DROP TRIGGER reject_scan_audit ON audit_log; DROP FUNCTION reject_scan_audit()")

    def test_old_scan_evidence_cannot_cross_identity_change(self):
        self.set_inventory_mac("02:00:00:00:00:01")
        self.scan_with_mac()
        self.set_inventory_mac("02:00:00:00:00:02")
        self.scan_with_mac(mac="02:00:00:00:00:02", observed_at="2025-12-01T00:00:00Z")
        self.assertEqual(self.observation_times(), (None, None))

    def test_conflict_leaves_all_fields_pending_and_review_can_override(self):
        result_id, status = self.auto({"system_name": "Scanned", "os": "Linux", "description": "scan"})
        self.assertEqual(status, "pending_review")
        entry, rows = self.fetch()
        self.assertEqual(entry[:3], ("Analyst", None, "  "))
        self.assertEqual(entry[3], [])
        self.assertEqual(rows[0], ("pending_review", None, None))
        self.assertTrue(self.db.approve_scan_result_identity(result_id, "Reviewer", {"system_name": "Chosen"}))
        entry, rows = self.fetch()
        self.assertEqual(entry[0], "Chosen")
        self.assertEqual(entry[3][0]["analyst"], "Reviewer")
        self.assertEqual(rows[0][0], "approved")
        self.assertEqual(rows[0][2], "Reviewer")
        self.assertIsNotNone(rows[0][1])

    def test_decided_results_cannot_be_approved_or_rejected_again(self):
        result_id, status = self.auto({"system_name": "Scanned"})
        self.assertEqual(status, "pending_review")
        self.assertTrue(self.db.reject_scan_result_identity(result_id, "Reviewer"))
        with self.assertRaises(ScanReviewStateError):
            self.db.approve_scan_result_identity(result_id, "Other")
        with self.assertRaises(ScanReviewStateError):
            self.db.reject_scan_result_identity(result_id, "Other")
        entry, rows = self.fetch()
        self.assertEqual(entry[0], "Analyst")
        self.assertEqual(rows[0], ("rejected", None, "Reviewer"))

        approved_id, _ = self.auto({"system_name": "Scanned"})
        self.assertTrue(self.db.approve_scan_result_identity(approved_id, "Reviewer"))
        with self.assertRaises(ScanReviewStateError):
            self.db.approve_scan_result_identity(approved_id, "Other", {"system_name": "Replay"})
        self.assertEqual(self.fetch()[0][0], "Scanned")

    def test_competing_approve_and_reject_only_one_can_win(self):
        result_id, _ = self.auto({"system_name": "Scanned"})
        barrier = threading.Barrier(2)
        def decide(action):
            barrier.wait(timeout=5)
            try:
                return (action, self.db.approve_scan_result_identity(result_id, "Approver")
                        if action == "approve" else self.db.reject_scan_result_identity(result_id, "Rejecter"))
            except ScanReviewStateError:
                return (action, False)
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(decide, ("approve", "reject")))
        self.assertEqual(sum(ok for _, ok in results), 1)
        entry, rows = self.fetch()
        if rows[0][0] == "approved":
            self.assertEqual(entry[0], "Scanned")
            self.assertEqual(rows[0][2], "Approver")
        else:
            self.assertEqual(rows[0][0], "rejected")
            self.assertEqual(entry[0], "Analyst")
            self.assertEqual(rows[0][2], "Rejecter")

    def test_batch_review_reports_already_decided_as_failed(self):
        result_id, _ = self.auto({"system_name": "Scanned"})
        service = IPAMAdvancedService.__new__(IPAMAdvancedService)
        service.db = self.db
        self.assertEqual(service.batch_review_scan_results([result_id], "reject", "Reviewer")["succeeded"], [result_id])
        result = service.batch_review_scan_results([result_id], "approve", "Other")
        self.assertEqual(result["failed"], [result_id])
        self.assertEqual(self.fetch()[0][0], "Analyst")

    def test_equal_fields_and_empty_fields_auto_apply(self):
        _, status = self.auto({"system_name": "Analyst", "os": "Linux"})
        entry, rows = self.fetch()
        self.assertEqual(status, "auto_applied")
        self.assertEqual(entry[:2], ("Analyst", "Linux"))
        self.assertIsNotNone(rows[0][1])
        self.assertNotIn("System Name:", entry[3][0]["text"])

    def test_invalid_review_values_do_not_apply_or_approve(self):
        for field in ("criticality", "security_zone"):
            with self.subTest(field=field):
                result_id, _ = self.auto({"system_name": "Scanned", field: "high" if field == "criticality" else "dmz"})
                with self.assertRaisesRegex(ValueError, f"Invalid {field}"):
                    self.db.approve_scan_result_identity(result_id, "Reviewer", {"system_name": "Chosen", field: "invalid"})
                entry, rows = self.fetch()
                self.assertEqual(entry[0], "Analyst")
                self.assertEqual(entry[3], [])
                self.assertEqual(rows[-1][0], "pending_review")

    def test_insert_failure_rolls_back_identity_and_history(self):
        with self.assertRaises(psycopg2.Error):
            self.auto({"os": "Linux"}, method="fail")
        entry, rows = self.fetch()
        self.assertIsNone(entry[1])
        self.assertEqual(entry[3], [])
        self.assertEqual(rows, [])

    def test_approval_write_failure_rolls_back_identity_and_history(self):
        result_id, _ = self.auto({"system_name": "Scanned"})
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute("""
                    CREATE FUNCTION fail_approval() RETURNS trigger LANGUAGE plpgsql AS $$
                    BEGIN RAISE EXCEPTION 'injected'; END $$;
                    CREATE TRIGGER fail_review BEFORE UPDATE ON ipam_scan_results
                    FOR EACH ROW EXECUTE FUNCTION fail_approval();
                """)
        try:
            with self.assertRaises(psycopg2.Error):
                self.db.approve_scan_result_identity(result_id, "Reviewer")
            entry, rows = self.fetch()
            self.assertEqual(entry[0], "Analyst")
            self.assertEqual(entry[3], [])
            self.assertEqual(rows[0][0], "pending_review")
        finally:
            with self.connect() as conn:
                with conn.cursor() as cur:
                    cur.execute("DROP TRIGGER fail_review ON ipam_scan_results; DROP FUNCTION fail_approval()")

    def test_concurrent_analyst_update_is_seen_after_row_lock(self):
        analyst = self.connect()
        cur = analyst.cursor()
        cur.execute("UPDATE ipam_entries SET system_name = 'Concurrent analyst' WHERE id = 1")
        started = threading.Event()
        finished = threading.Event()
        outcome = []

        def scan():
            started.set()
            try:
                outcome.append(self.auto({"system_name": "Scanned", "os": "Linux"}))
            finally:
                finished.set()

        worker = threading.Thread(target=scan)
        worker.start()
        try:
            self.assertTrue(started.wait(2))
            time.sleep(.2)
            self.assertFalse(finished.is_set(), "scan must wait for analyst transaction")
        finally:
            analyst.commit()
            cur.close()
            analyst.close()
            worker.join(5)
        self.assertFalse(worker.is_alive())
        self.assertEqual(outcome[0][1], "pending_review")
        entry, _ = self.fetch()
        self.assertEqual(entry[:2], ("Concurrent analyst", None))


if __name__ == "__main__":
    unittest.main()
