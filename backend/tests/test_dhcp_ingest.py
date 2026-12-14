"""DHCP evidence and safe, isolated IPAM application tests."""

import concurrent.futures
import asyncio
import os
import pathlib
import sys
import threading
import time
import unittest
import uuid
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import psycopg2
from fastapi import FastAPI, Header, HTTPException
from fastapi.testclient import TestClient

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from database import DatabaseHandler
from ipam_discovery_service import _normalize_lease_mac, ingest_dhcp_leases
from ipam_dhcp_review import (build_dhcp_review_router, DhcpReviewCapacityError,
                              lock_review_queue, persist_reviews)
from psycopg2.extras import RealDictCursor
from ipam_dhcp_identity import has_confirmed_dhcp_ack


class LeaseMacNormalizationTests(unittest.TestCase):
    def test_normalizes_common_forms(self):
        self.assertEqual(_normalize_lease_mac("aa:bb:cc:dd:ee:ff"), "AA:BB:CC:DD:EE:FF")
        self.assertEqual(_normalize_lease_mac("aabb.ccdd.eeff"), "AA:BB:CC:DD:EE:FF")
        self.assertEqual(_normalize_lease_mac("AA-BB-CC-DD-EE-FF"), "AA:BB:CC:DD:EE:FF")

    def test_rejects_unparseable(self):
        self.assertEqual(_normalize_lease_mac("nope"), "")
        self.assertEqual(_normalize_lease_mac(""), "")

    def test_ack_requires_explicit_consistent_message_types(self):
        for value in ("ACK", "DHCPACK", "DHCP_ACK", 5, ["DISCOVER", "OFFER", "REQUEST", "ACK"]):
            self.assertTrue(has_confirmed_dhcp_ack({"zeek.dhcp.msg_types": value}), value)
        for evidence in ({}, {"zeek.dhcp.msg_types": []},
                         {"zeek.dhcp.msg_types": ["ACK", "REQUEST"]},
                         {"zeek.dhcp.msg_types": ["NAK", "ACK"]},
                         {"zeek.dhcp.msg_types": ["UNKNOWN", "ACK"]},
                         {"zeek.dhcp.msg_types": True}, {"other": "ACK"},
                         {"zeek.dhcp.msg_types": "ACK", "dhcp.message_type": "OFFER"},
                         {"zeek.dhcp.msg_types": "ACK", "dhcp.state": "unknown"}):
            self.assertFalse(has_confirmed_dhcp_ack(evidence), evidence)

    def test_ack_metadata_must_be_known_and_noncontradictory(self):
        for field in ("message.lease_state", "message.state", "zeek.dhcp.lease_state",
                      "zeek.dhcp.state", "dhcp.lease_state", "dhcp.state"):
            for value in ("active", "bound", "leased", "assigned", "ACK"):
                with self.subTest(field=field, state=value):
                    self.assertTrue(has_confirmed_dhcp_ack({"dhcp.message_type": "ACK", field: value}))
            for value in ("released", "expired", "NAK", "unknown", "", None, True, ["active", "expired"]):
                with self.subTest(field=field, state=value):
                    self.assertFalse(has_confirmed_dhcp_ack({"dhcp.message_type": "ACK", field: value}))
        self.assertFalse(has_confirmed_dhcp_ack({"dhcp.state": "bound"}))
        self.assertFalse(has_confirmed_dhcp_ack(
            {"dhcp.message_type": "ACK", "message.msg_type": "OFFER", "dhcp.state": "bound"}))


class DhcpIngestionTests(unittest.IsolatedAsyncioTestCase):
    @staticmethod
    def _response(hits):
        class Response:
            def raise_for_status(self):
                return None

            def json(self):
                return {"hits": {"hits": hits}}

        return Response()

    async def test_prefers_dhcp_index_and_extracts_native_zeek_fields(self):
        client = type("Client", (), {})()
        client.post = AsyncMock(return_value=self._response([
            {"_source": {
                "@timestamp": "2026-05-01T12:00:00Z",
                "zeek": {"dhcp": {
                    "address": {"assigned": "192.0.2.15", "mac": "aa:bb:cc:dd:ee:ff"},
                    "hostname": "workstation-15",
                }},
            }},
            {"_source": {
                "@timestamp": "2026-05-01T11:00:00Z",
                "zeek.dhcp.address.assigned": "192.0.2.16",
                "zeek.dhcp.address.mac": "invalid",
                "zeek.dhcp.hostname": "workstation-16",
                "zeek.dhcp.address.requested": "192.0.2.99",
            }},
        ]))
        source = type("Source", (), {
            "name": "test-es",
            "source_id": 1,
            "_get_client": lambda self: client,
            "discover_schema": AsyncMock(return_value=[
                {"name": "large-zeek-conn", "data_type": "network_connections", "docs_count": 9000000},
                {"name": "zeek-dhcp", "data_type": "network_metadata", "docs_count": 10},
                {"name": "another-dhcp", "data_type": "dhcp", "docs_count": 5},
            ]),
        })()
        applied_leases = []
        db = type("Database", (), {})()
        db.apply_dhcp_lease_bindings = lambda leases, **kwargs: (
            applied_leases.extend(leases) or {
                "matched": len(leases), "macs_updated": 1, "hostnames_filled": 2,
                "review_required": 0, "review_counts": {}, "observations": leases,
            }
        )
        manager = type("Manager", (), {"get_es_sources": lambda self: [source]})()

        result = await ingest_dhcp_leases(manager, db, max_leases=10)

        self.assertEqual(result["leases_found"], 2)
        self.assertEqual(client.post.await_args.args[0].split("/_search")[0], "/zeek-dhcp,another-dhcp")
        self.assertEqual(applied_leases[0]["mac"], "AA:BB:CC:DD:EE:FF")
        self.assertEqual(applied_leases[0]["hostname"], "workstation-15")
        self.assertEqual(applied_leases[1]["mac"], "")
        self.assertEqual(applied_leases[1]["ip"], "192.0.2.16")

    async def test_pages_within_global_limit_and_keeps_requested_address_as_evidence(self):
        first_page = [
            {"_source": {"zeek.dhcp.address.assigned": f"10.0.{i // 254}.{i % 254 + 1}",
                          "zeek.dhcp.address.mac": "aa:bb:cc:dd:ee:ff"}}
            for i in range(1, 501)
        ]
        second_page = [{"_source": {
            "zeek.dhcp.address.requested": "203.0.113.250",
            "zeek.dhcp.address.mac": "aa:bb:cc:dd:ee:ff",
        }}]
        client = type("Client", (), {})()
        client.post = AsyncMock(side_effect=[
            self._response(first_page), self._response(second_page),
        ])
        source = type("Source", (), {
            "name": "test-es",
            "source_id": 1,
            "_get_client": lambda self: client,
            "discover_schema": AsyncMock(return_value=[
                {"name": "combined-zeek", "data_type": "network_metadata", "docs_count": 1000},
            ]),
        })()
        applied_leases = []
        db = type("Database", (), {})()
        db.apply_dhcp_lease_bindings = lambda leases, **kwargs: {
            "matched": len(leases), "macs_updated": len(leases), "hostnames_filled": 0,
            "review_required": 0, "review_counts": {}, "observations": leases,
        } if not applied_leases.extend(leases) else None
        manager = type("Manager", (), {"get_es_sources": lambda self: [source]})()

        result = await ingest_dhcp_leases(manager, db, max_leases=501)

        self.assertEqual(client.post.await_count, 2)
        self.assertEqual(result["leases_found"], 501)
        self.assertEqual(client.post.await_args_list[0].kwargs["json"]["size"], 500)
        self.assertEqual(client.post.await_args_list[1].kwargs["json"]["from"], 500)
        requested = next(lease for lease in applied_leases if lease["ip"] == "203.0.113.250")
        self.assertEqual(requested["ip_evidence_field"], "zeek.dhcp.address.requested")

    async def test_preserves_each_source_and_conflicting_events(self):
        hits = [
            {"_source": {"@timestamp": "2026-05-01T12:00:00Z",
                         "zeek.dhcp.address.assigned": "192.0.2.5",
                         "zeek.dhcp.address.mac": "02:00:00:00:00:01"}},
            {"_source": {"@timestamp": "2026-05-01T11:00:00Z",
                         "zeek.dhcp.address.assigned": "192.0.2.5",
                         "zeek.dhcp.address.mac": "02:00:00:00:00:02"}},
        ]
        def source(source_id):
            client = type("Client", (), {})()
            client.post = AsyncMock(return_value=self._response(hits))
            return type("Source", (), {
                "source_id": source_id, "name": f"source-{source_id}",
                "_get_client": lambda self: client,
                "discover_schema": AsyncMock(return_value=[
                    {"name": "zeek-dhcp", "data_type": "dhcp", "docs_count": 2}]),
            })()
        sources = [source(1), source(2)]
        recorded = {}
        def apply(leases, **kwargs):
            recorded.update(leases=leases, **kwargs)
            return {"matched": 0, "macs_updated": 0, "hostnames_filled": 0,
                    "review_required": 0, "review_counts": {}, "observations": leases}
        db = type("Database", (), {})()
        db.apply_dhcp_lease_bindings = apply
        manager = type("Manager", (), {"get_es_sources": lambda self: sources})()
        result = await ingest_dhcp_leases(manager, db, max_leases=10)
        self.assertEqual(result["leases_found"], 4)
        self.assertEqual({(x["data_source_id"], x["mac"]) for x in recorded["leases"]},
                         {(source_id, mac) for source_id in (1, 2)
                          for mac in ("02:00:00:00:00:01", "02:00:00:00:00:02")})
        self.assertTrue(recorded["collection_complete"])

    async def test_same_identity_different_lease_states_are_not_coalesced(self):
        hits = [{"_source": {"zeek.dhcp.address.assigned": "192.0.2.5",
                              "zeek.dhcp.address.mac": "02:00:00:00:00:01",
                              "zeek.dhcp.msg_types": [state]}} for state in ("ACK", "OFFER")]
        hits.append({"_source": {"zeek.dhcp.address.assigned": "192.0.2.6"}})
        hits.append({"_source": {"zeek.dhcp.address.mac": "02:00:00:00:00:03"}})
        client = type("Client", (), {})()
        client.post = AsyncMock(return_value=self._response(hits))
        source = type("Source", (), {"name": "source", "source_id": 1,
            "_get_client": lambda self: client,
            "discover_schema": AsyncMock(return_value=[
                {"name": "dhcp", "data_type": "dhcp", "docs_count": 4}])})()
        recorded = []
        def apply(leases, **kwargs):
            recorded.extend(leases)
            return {"matched": 0, "macs_updated": 0, "hostnames_filled": 0,
                    "review_required": 0, "review_counts": {}, "observations": leases}
        db = type("Database", (), {})()
        db.apply_dhcp_lease_bindings = apply
        manager = type("Manager", (), {"get_es_sources": lambda self: [source]})()
        result = await ingest_dhcp_leases(manager, db, max_leases=10)
        self.assertEqual(result["leases_found"], 4)
        self.assertEqual([o["dhcp_message_evidence"] for o in recorded[:2]],
                         [{"zeek.dhcp.msg_types": ["ACK"]}, {"zeek.dhcp.msg_types": ["OFFER"]}])
        self.assertEqual(recorded[2]["ip"], "192.0.2.6")
        self.assertEqual(recorded[3]["ip"], "")
        self.assertIn("zeek.dhcp.msg_types", client.post.await_args.kwargs["json"]["_source"])

    async def test_explicit_null_lease_state_is_preserved_and_unconfirmed(self):
        hits = [
            {"_source": {"zeek.dhcp.address.assigned": "192.0.2.5",
                         "zeek.dhcp.msg_types": "ACK", "dhcp.state": None}},
            {"_source": {"zeek": {"dhcp": {"address": {"assigned": "192.0.2.6"},
                                              "msg_types": "ACK", "lease_state": None}}}},
            {"_source": {"message": {"assigned_addr": "192.0.2.7",
                                     "msg_type": "ACK", "state": None}}},
            {"_source": {"zeek.dhcp.address.assigned": "192.0.2.8",
                         "zeek.dhcp.msg_types": "ACK"}},
        ]
        client = type("Client", (), {})()
        client.post = AsyncMock(return_value=self._response(hits))
        source = type("Source", (), {"name": "source", "source_id": 1,
            "_get_client": lambda self: client,
            "discover_schema": AsyncMock(return_value=[
                {"name": "dhcp", "data_type": "dhcp", "docs_count": 4}])})()
        recorded = []
        def apply(leases, **kwargs):
            recorded.extend(leases)
            return {"matched": 0, "macs_updated": 0, "hostnames_filled": 0,
                    "review_required": 0, "review_counts": {}, "observations": leases}
        db = type("Database", (), {"apply_dhcp_lease_bindings": staticmethod(apply)})()
        manager = type("Manager", (), {"get_es_sources": lambda self: [source]})()
        await ingest_dhcp_leases(manager, db, max_leases=10)
        self.assertEqual(len(recorded), 4)
        self.assertEqual([has_confirmed_dhcp_ack(o["dhcp_message_evidence"]) for o in recorded],
                         [False, False, False, True])
        self.assertIsNone(recorded[0]["dhcp_message_evidence"]["dhcp.state"])
        self.assertIsNone(recorded[1]["dhcp_message_evidence"]["zeek.dhcp.lease_state"])
        self.assertIsNone(recorded[2]["dhcp_message_evidence"]["message.state"])

    async def test_source_error_marks_evidence_incomplete_before_database_application(self):
        client = type("Client", (), {})()
        client.post = AsyncMock(return_value=self._response([{"_source": {
            "zeek.dhcp.address.assigned": "192.0.2.5",
            "zeek.dhcp.address.mac": "02:00:00:00:00:01"}}]))
        healthy = type("Source", (), {"name": "healthy", "source_id": 1,
            "_get_client": lambda self: client,
            "discover_schema": AsyncMock(return_value=[
                {"name": "dhcp", "data_type": "dhcp", "docs_count": 1}])})()
        broken = type("Source", (), {"name": "broken", "source_id": 2,
            "_get_client": lambda self: (_ for _ in ()).throw(RuntimeError("synthetic failure"))})()
        recorded = {}
        def apply(leases, **kwargs):
            recorded.update(kwargs)
            return {"matched": 0, "macs_updated": 0, "hostnames_filled": 0,
                    "review_required": len(leases), "review_counts": {"incomplete_collection": len(leases)},
                    "observations": leases}
        db = type("Database", (), {})()
        db.apply_dhcp_lease_bindings = apply
        manager = type("Manager", (), {"get_es_sources": lambda self: [healthy, broken]})()
        result = await ingest_dhcp_leases(manager, db, max_leases=10)
        self.assertFalse(recorded["collection_complete"])
        self.assertFalse(result["collection_complete"])
        self.assertEqual(result["source_errors"][0]["source_id"], 2)

    async def test_omitted_candidate_indices_prevent_writes(self):
        client = type("Client", (), {})()
        client.post = AsyncMock(return_value=self._response([{"_source": {
            "zeek.dhcp.address.assigned": "192.0.2.5",
            "zeek.dhcp.address.mac": "02:00:00:00:00:01"}}]))
        source = type("Source", (), {"name": "source", "source_id": 1,
            "_get_client": lambda self: client,
            "discover_schema": AsyncMock(return_value=[
                {"name": "dhcp", "data_type": "dhcp", "docs_count": 1},
                {"name": "zeek-other", "data_type": "network_metadata", "docs_count": 1}])})()
        recorded = {}
        def apply(leases, **kwargs):
            recorded.update(kwargs)
            return {"matched": 0, "macs_updated": 0, "hostnames_filled": 0,
                    "review_required": len(leases), "review_counts": {"incomplete_collection": len(leases)},
                    "observations": leases}
        db = type("Database", (), {})()
        db.apply_dhcp_lease_bindings = apply
        manager = type("Manager", (), {"get_es_sources": lambda self: [source]})()
        result = await ingest_dhcp_leases(manager, db, max_leases=10)
        self.assertFalse(recorded["collection_complete"])
        self.assertEqual(result["truncations"][0]["reason"], "unqueried_indices")
        self.assertEqual(result["truncations"][0]["indices"], ["zeek-other"])

    async def test_strict_schema_failure_is_not_treated_as_an_empty_source(self):
        source = type("Source", (), {"name": "source", "source_id": 1,
            "_get_client": lambda self: object(),
            "discover_schema": AsyncMock(return_value=[]),
            "discover_schema_for_ipam": AsyncMock(side_effect=RuntimeError("schema unavailable"))})()
        recorded = {}
        def apply(leases, **kwargs):
            recorded.update(kwargs)
            return {"matched": 0, "macs_updated": 0, "hostnames_filled": 0,
                    "review_required": 0, "review_counts": {}, "observations": []}
        db = type("Database", (), {})()
        db.apply_dhcp_lease_bindings = apply
        manager = type("Manager", (), {"get_es_sources": lambda self: [source]})()
        result = await ingest_dhcp_leases(manager, db)
        self.assertFalse(recorded["collection_complete"])
        self.assertEqual(result["source_errors"][0]["source_id"], 1)
        source.discover_schema.assert_not_awaited()


@unittest.skipUnless(os.getenv("METIS_DISPOSABLE_TEST_DSN"), "requires disposable PostgreSQL")
class DhcpLeaseBindingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dsn = os.environ["METIS_DISPOSABLE_TEST_DSN"]
        cls.schema = "dhcp_test_" + uuid.uuid4().hex
        cls.admin = psycopg2.connect(cls.dsn)
        cls.admin.autocommit = True
        with cls.admin.cursor() as cur:
            cur.execute(f'CREATE SCHEMA "{cls.schema}"')
            cur.execute(f'SET search_path TO "{cls.schema}"')
            cur.execute("""
                CREATE TABLE external_data_sources (id serial PRIMARY KEY, source_type text DEFAULT 'elasticsearch');
                CREATE TABLE analyst_profiles (id serial PRIMARY KEY);
                CREATE TABLE ipam_locations (id serial PRIMARY KEY, name text NOT NULL UNIQUE);
                CREATE TABLE ipam_entries (
                    id serial PRIMARY KEY, network text NOT NULL, network_location text NOT NULL,
                    mac_address text, system_name text, owner_analyst_id integer,
                    updated_at timestamp DEFAULT now(),
                    UNIQUE(network, network_location));
                CREATE TABLE audit_log (id serial PRIMARY KEY, action text, category text, actor_id int,
                    actor_name text, actor_email text, target_type text, target_id int,
                    target_name text, details jsonb);
                CREATE TABLE ipam_discoveries (id serial PRIMARY KEY, ip_address text, data_source_id int,
                    status text, suggested_fields jsonb DEFAULT '{}', updated_at timestamp DEFAULT now());
                INSERT INTO external_data_sources DEFAULT VALUES;
                INSERT INTO external_data_sources DEFAULT VALUES;
                INSERT INTO analyst_profiles DEFAULT VALUES;
                INSERT INTO ipam_locations(name) VALUES ('A'), ('B');""")
            migrations = BACKEND_DIR / "migrations"
            for name in ("0011_ipam_discovery_location_mappings.sql", "0012_ipam_discovery_mapping_lock.sql",
                         "0015_ipam_dhcp_review.sql", "0018_ipam_asset_freshness.sql",
                         "0019_ipam_identity_history.sql", "0020_ipam_dhcp_review_identity.sql"):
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
            cur.execute("TRUNCATE ipam_dhcp_review_tombstones, ipam_dhcp_reviews, ipam_entries, ipam_discovery_location_mappings, audit_log RESTART IDENTITY")

    def mapping(self, source, subnet, location):
        with self.admin.cursor() as cur:
            cur.execute("""INSERT INTO ipam_discovery_location_mappings
                (data_source_id, subnet, network_location) VALUES (%s, %s, %s)""",
                (source, subnet, location))

    def entry(self, network, location="A", mac=None, name=None):
        with self.admin.cursor() as cur:
            cur.execute("""INSERT INTO ipam_entries (network, network_location, mac_address, system_name)
                VALUES (%s, %s, %s, %s) RETURNING id""", (network, location, mac, name))
            return cur.fetchone()[0]

    def identity(self, entry_id):
        with self.admin.cursor() as cur:
            cur.execute("SELECT mac_address, system_name FROM ipam_entries WHERE id=%s", (entry_id,))
            return cur.fetchone()

    @staticmethod
    def lease(source=1, ip="198.51.100.5", mac="02:00:00:00:00:01", name="host-a"):
        return {"ip": ip, "data_source_id": source, "source": f"source-{source}",
                "mac": mac, "hostname": name, "observed_at": "2026-01-01T00:00:00Z",
                "ip_evidence_field": "zeek.dhcp.address.assigned",
                "mac_evidence_field": "zeek.dhcp.address.mac",
                "dhcp_message_evidence": {"zeek.dhcp.msg_types": ["REQUEST", "ACK"]}}

    def test_two_sources_same_ip_update_only_their_own_mapped_locations(self):
        self.mapping(1, "198.51.100.0/24", "A")
        self.mapping(2, "198.51.100.0/24", "B")
        a = self.entry("198.51.100.5", "A")
        b = self.entry("198.51.100.5", "B")
        actor = {"id": 7, "name": "Synthetic Analyst", "email": "analyst@example.test"}
        result = self.db.apply_dhcp_lease_bindings([
            self.lease(1), self.lease(2, mac="02:00:00:00:00:02", name="host-b")], actor=actor)
        self.assertEqual((result["matched"], result["macs_updated"], result["hostnames_filled"]), (2, 2, 2))
        self.assertEqual(self.identity(a), ("02:00:00:00:00:01", "host-a"))
        self.assertEqual(self.identity(b), ("02:00:00:00:00:02", "host-b"))
        self.assertEqual({o["data_source_id"] for o in result["observations"]}, {1, 2})
        with self.admin.cursor() as cur:
            cur.execute("""SELECT actor_id, actor_name, details FROM audit_log
                           WHERE action='dhcp_lease_identity_update' ORDER BY id""")
            history = cur.fetchall()
        self.assertEqual([(h[0], h[1]) for h in history], [(7, "Synthetic Analyst")] * 2)
        self.assertEqual(history[1][2]["observations"][0]["data_source_id"], 2)

    def test_observation_times_are_location_aware_and_monotonic(self):
        self.mapping(1, "198.51.100.0/24", "A")
        self.mapping(2, "198.51.100.0/24", "B")
        a = self.entry("198.51.100.5", "A")
        b = self.entry("198.51.100.5", "B")
        self.db.apply_dhcp_lease_bindings([self.lease()])
        older = self.lease()
        older["observed_at"] = "2025-01-01T00:00:00+00:00"
        self.db.apply_dhcp_lease_bindings([older])
        with self.admin.cursor() as cur:
            cur.execute("SELECT id, first_observed_at, last_observed_at FROM ipam_entries ORDER BY id")
            rows = cur.fetchall()
        self.assertEqual(rows[0][0], a)
        self.assertEqual(rows[0][1].isoformat(), "2025-01-01T00:00:00+00:00")
        self.assertEqual(rows[0][2].isoformat(), "2026-01-01T00:00:00+00:00")
        self.assertEqual(rows[1], (b, None, None))

    def test_unknown_and_conflicting_evidence_does_not_refresh(self):
        self.mapping(1, "198.51.100.0/24", "A")
        entry = self.entry("198.51.100.5", "A", mac="02:00:00:00:00:01", name="host-a")
        for value in ("", "2026-01-01T00:00:00", "not-a-time", "2999-01-01T00:00:00Z"):
            lease = self.lease()
            lease["observed_at"] = value
            self.db.apply_dhcp_lease_bindings([lease])
        conflict = self.lease(mac="02:00:00:00:00:02")
        result = self.db.apply_dhcp_lease_bindings([conflict])
        self.assertEqual(result["review_counts"], {"identity_conflict": 1})
        with self.admin.cursor() as cur:
            cur.execute("SELECT mac_address, first_observed_at, last_observed_at FROM ipam_entries WHERE id=%s", (entry,))
            self.assertEqual(cur.fetchone(), ("02:00:00:00:00:01", None, None))
            cur.execute("SELECT reason FROM ipam_dhcp_reviews WHERE status='pending'")
            self.assertEqual(cur.fetchone()[0], "identity_conflict")

    def test_freshness_and_history_roll_back_together(self):
        self.mapping(1, "198.51.100.0/24", "A")
        entry = self.entry("198.51.100.5", "A", mac="02:00:00:00:00:01", name="host-a")
        with self.admin.cursor() as cur:
            cur.execute("""CREATE FUNCTION reject_freshness_audit() RETURNS trigger AS $$
                BEGIN RAISE EXCEPTION 'synthetic history failure'; END; $$ LANGUAGE plpgsql""")
            cur.execute("""CREATE TRIGGER reject_freshness_audit BEFORE INSERT ON audit_log
                FOR EACH ROW EXECUTE FUNCTION reject_freshness_audit()""")
        try:
            with self.assertRaises(Exception):
                self.db.apply_dhcp_lease_bindings([self.lease()])
            with self.admin.cursor() as cur:
                cur.execute("SELECT last_observed_at FROM ipam_entries WHERE id=%s", (entry,))
                self.assertIsNone(cur.fetchone()[0])
        finally:
            with self.admin.cursor() as cur:
                cur.execute("DROP TRIGGER reject_freshness_audit ON audit_log")
                cur.execute("DROP FUNCTION reject_freshness_audit()")

    def test_inventory_identity_change_invalidates_old_freshness(self):
        self.mapping(1, "198.51.100.0/24", "A")
        entry = self.entry("198.51.100.5", "A")
        self.db.apply_dhcp_lease_bindings([self.lease()])
        with self.admin.cursor() as cur:
            cur.execute("SELECT last_observed_at FROM ipam_entries WHERE id=%s", (entry,))
            self.assertIsNotNone(cur.fetchone()[0])
            cur.execute("UPDATE ipam_entries SET mac_address=%s WHERE id=%s",
                        ("02:00:00:00:00:02", entry))
            cur.execute("SELECT first_observed_at, last_observed_at FROM ipam_entries WHERE id=%s", (entry,))
            self.assertEqual(cur.fetchone(), (None, None))

    def test_ip_reuse_history_records_before_after_identity_actor_and_assigned_analyst(self):
        entry = self.entry("198.51.100.5", "A", mac="02:00:00:00:00:01")
        with self.admin.cursor() as cur:
            cur.execute("UPDATE ipam_entries SET owner_analyst_id=2 WHERE id=%s", (entry,))
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("""SELECT set_config('metis.ipam_actor_id','1',true),
                                  set_config('metis.ipam_actor_name','Authenticated analyst',true),
                                  set_config('metis.ipam_actor_email','actor@example.test',true)""")
            cur.execute("UPDATE ipam_entries SET network=%s WHERE id=%s",
                        ("198.51.100.55", entry))
        with self.admin.cursor() as cur:
            cur.execute("""SELECT actor_id, actor_name, details FROM audit_log
                           WHERE action='ipam_identity_changed' AND target_id=%s""", (entry,))
            actor_id, actor_name, history = cur.fetchone()
        self.assertEqual((actor_id, actor_name), (1, "Authenticated analyst"))
        self.assertEqual(history["previous"]["network"], "198.51.100.5")
        self.assertEqual(history["current"]["network"], "198.51.100.55")
        self.assertEqual(history["previous"]["assigned_analyst_id"], 2)
        self.assertEqual(history["current"]["assigned_analyst_id"], 2)

    def test_fill_empty_mac_replaces_old_identity_times_and_rejects_replay(self):
        self.mapping(1, "198.51.100.0/24", "A")
        entry = self.entry("198.51.100.5", "A")
        with self.admin.cursor() as cur:
            cur.execute("""UPDATE ipam_entries SET first_observed_at='2025-01-01T00:00:00Z',
                last_observed_at='2025-06-01T00:00:00Z' WHERE id=%s""", (entry,))
        older = self.lease()
        older["observed_at"] = "2025-05-01T00:00:00Z"
        result = self.db.apply_dhcp_lease_bindings([older])
        self.assertEqual(result["review_counts"], {"stale_or_unknown_observation_time": 1})
        self.assertIsNone(self.identity(entry)[0])
        unknown = self.lease()
        unknown["observed_at"] = None
        self.assertEqual(self.db.apply_dhcp_lease_bindings([unknown])["review_counts"],
                         {"stale_or_unknown_observation_time": 1})
        newer = self.lease()
        newer["observed_at"] = "2025-07-01T00:00:00Z"
        newer["dhcp_message_evidence"]["dhcp.state"] = "bound"
        self.assertEqual(self.db.apply_dhcp_lease_bindings([older, newer])["macs_updated"], 1)
        with self.admin.cursor() as cur:
            cur.execute("""SELECT first_observed_at, last_observed_at, freshness_observation_floor_at
                           FROM ipam_entries WHERE id=%s""", (entry,))
            first, last, floor = cur.fetchone()
        self.assertEqual(first.isoformat(), "2025-07-01T00:00:00+00:00")
        self.assertEqual(last, first)
        self.assertEqual(floor.isoformat(), "2025-06-01T00:00:00+00:00")
        self.db.apply_dhcp_lease_bindings([older])
        with self.admin.cursor() as cur:
            cur.execute("SELECT first_observed_at, last_observed_at FROM ipam_entries WHERE id=%s", (entry,))
            self.assertEqual(cur.fetchone(), (first, last))

    def test_new_mac_evidence_with_conflicting_state_is_reviewed(self):
        self.mapping(1, "198.51.100.0/24", "A")
        entry = self.entry("198.51.100.5")
        lease = self.lease()
        lease["dhcp_message_evidence"]["dhcp.state"] = "released"
        self.assertEqual(self.db.apply_dhcp_lease_bindings([lease])["review_counts"], {"unconfirmed_lease": 1})
        self.assertEqual(self.identity(entry), (None, None))
        lease["dhcp_message_evidence"]["dhcp.state"] = "active"
        self.assertEqual(self.db.apply_dhcp_lease_bindings([lease])["macs_updated"], 1)

    def test_replay_cannot_refill_a_cleared_identity(self):
        self.mapping(1, "198.51.100.0/24", "A")
        entry = self.entry("198.51.100.5", mac="02:00:00:00:00:09")
        with self.admin.cursor() as cur:
            cur.execute("UPDATE ipam_entries SET mac_address=NULL WHERE id=%s", (entry,))
        result = self.db.apply_dhcp_lease_bindings([self.lease()])
        self.assertEqual(result["review_counts"], {"stale_or_unknown_observation_time": 1})
        self.assertIsNone(self.identity(entry)[0])
        with self.admin.cursor() as cur:
            cur.execute("SELECT first_observed_at, last_observed_at FROM ipam_entries WHERE id=%s", (entry,))
            self.assertEqual(cur.fetchone(), (None, None))

    def test_unlocated_bindings_never_overwrite_and_conflicts_are_reviewable(self):
        a = self.entry("198.51.100.5", "A", mac="02:00:00:00:00:01")
        b = self.entry("198.51.100.5", "B", mac="02:00:00:00:00:03")
        updates = [("198.51.100.5", "02:00:00:00:00:02")]
        self.assertEqual(self.db.batch_update_ipam_mac_addresses(updates), 0)
        self.assertEqual(self.db.batch_update_ipam_mac_addresses(updates), 0)
        self.assertEqual(self.identity(a)[0], "02:00:00:00:00:01")
        self.assertEqual(self.identity(b)[0], "02:00:00:00:00:03")
        with self.admin.cursor() as cur:
            cur.execute("SELECT reason, evidence FROM ipam_dhcp_reviews WHERE status='pending'")
            rows = cur.fetchall()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][0], "unlocated_identity_conflict")
        self.assertEqual(rows[0][1]["candidate_locations"], ["A", "B"])

    def test_unlocated_binding_does_not_fill_empty_mac_and_queue_failure_propagates(self):
        empty = self.entry("198.51.100.5", "A")
        self.assertEqual(self.db.batch_update_ipam_mac_addresses(
            [("198.51.100.5", "02:00:00:00:00:01")]), 0)
        self.assertIsNone(self.identity(empty)[0])
        conflicting = [("198.51.100.5", "02:00:00:00:00:01"),
                       ("198.51.100.5", "02:00:00:00:00:02")]
        with patch("ipam_dhcp_review.QUEUE_LIMIT", 0):
            with self.assertRaises(DhcpReviewCapacityError):
                self.db.batch_update_ipam_mac_addresses(conflicting)
        self.assertIsNone(self.identity(empty)[0])
        with self.admin.cursor() as cur:
            cur.execute("SELECT count(*) FROM ipam_dhcp_reviews")
            self.assertEqual(cur.fetchone()[0], 0)

    def test_unmapped_and_ambiguous_never_write(self):
        a, b = self.entry("198.51.100.5", "A"), self.entry("198.51.100.5", "B")
        unmapped = self.db.apply_dhcp_lease_bindings([self.lease()])
        self.assertEqual(unmapped["review_counts"], {"unmapped_location": 1})
        self.mapping(1, "198.51.100.0/24", "A")
        self.mapping(1, "198.51.100.0/25", "B")
        ambiguous = self.db.apply_dhcp_lease_bindings([self.lease()])
        self.assertEqual(ambiguous["review_counts"], {"ambiguous_location": 1})
        self.assertEqual(ambiguous["observations"][0]["candidate_locations"], ["A", "B"])
        self.assertEqual(self.identity(a), (None, None))
        self.assertEqual(self.identity(b), (None, None))

    def test_conflicting_existing_mac_or_hostname_blocks_both_writes(self):
        self.mapping(1, "198.51.100.0/24", "A")
        a = self.entry("198.51.100.5", mac="02:00:00:00:00:99")
        b = self.entry("198.51.100.6", name="operator-name")
        result = self.db.apply_dhcp_lease_bindings([self.lease(), self.lease(ip="198.51.100.6")])
        self.assertEqual(result["review_counts"], {"identity_conflict": 2})
        self.assertEqual(self.identity(a), ("02:00:00:00:00:99", None))
        self.assertEqual(self.identity(b), (None, "operator-name"))
        self.assertEqual(result["macs_updated"], 0)
        self.assertEqual(result["hostnames_filled"], 0)

    def test_conflicting_observations_are_reviewed_without_source_order_bias(self):
        self.mapping(1, "198.51.100.0/24", "A")
        self.mapping(2, "198.51.100.0/24", "A")
        entry = self.entry("198.51.100.5")
        observations = [self.lease(1), self.lease(2, mac="02:00:00:00:00:02")]
        for items in (observations, list(reversed(observations))):
            result = self.db.apply_dhcp_lease_bindings(items)
            self.assertEqual(result["review_counts"], {"conflicting_observations": 2})
            self.assertEqual(self.identity(entry), (None, None))
            self.assertEqual({o["data_source_id"] for o in result["observations"]}, {1, 2})

    def test_conflicts_from_same_source_and_duplicate_host_entries_are_reviewed(self):
        self.mapping(1, "198.51.100.0/24", "A")
        self.entry("198.51.100.5")
        conflict = self.db.apply_dhcp_lease_bindings([self.lease(), self.lease(mac="02:00:00:00:00:02")])
        self.assertEqual(conflict["review_counts"], {"conflicting_observations": 2})
        self.entry("198.51.100.5/32")
        duplicate = self.db.apply_dhcp_lease_bindings([self.lease()])
        self.assertEqual(duplicate["review_counts"], {"ambiguous_inventory": 1})

    def test_identical_mac_is_not_overwritten_and_hostname_is_optional(self):
        self.mapping(1, "198.51.100.0/24", "A")
        self.mapping(1, "198.51.100.0/25", "A")
        entry = self.entry("198.51.100.5", mac="02-00-00-00-00-01")
        result = self.db.apply_dhcp_lease_bindings([self.lease()], fill_hostnames=False)
        self.assertEqual(result["macs_updated"], 0)
        self.assertEqual(self.identity(entry), ("02-00-00-00-00-01", None))
        result = self.db.apply_dhcp_lease_bindings([self.lease()])
        self.assertEqual(result["hostnames_filled"], 1)
        self.assertEqual(self.identity(entry), ("02-00-00-00-00-01", "host-a"))
        self.assertEqual(self.db.apply_dhcp_lease_bindings([self.lease()])["macs_updated"], 0)

    def test_incomplete_collection_never_writes(self):
        self.mapping(1, "198.51.100.0/24", "A")
        entry = self.entry("198.51.100.5")
        result = self.db.apply_dhcp_lease_bindings([self.lease()], collection_complete=False)
        self.assertEqual(result["review_counts"], {"incomplete_collection": 1})
        self.assertEqual(self.identity(entry), (None, None))

    def test_unknown_lease_states_and_hostname_only_are_durably_reviewed(self):
        self.mapping(1, "198.51.100.0/24", "A")
        for index, (evidence, mac, name, reason) in enumerate([
            ({}, "02:00:00:00:00:01", "host-a", "unconfirmed_lease"),
            ({"zeek.dhcp.msg_types": ["OFFER"]}, "02:00:00:00:00:01", "host-a", "unconfirmed_lease"),
            ({"zeek.dhcp.msg_types": ["NAK"]}, "02:00:00:00:00:01", "host-a", "unconfirmed_lease"),
            ({"zeek.dhcp.msg_types": ["ACK"]}, "", "host-a", "hostname_only"),
            ({"zeek.dhcp.msg_types": ["ACK"]}, "", None, "missing_mac"),
        ], start=10):
            ip = f"198.51.100.{index}"
            entry = self.entry(ip)
            lease = self.lease(ip=ip, mac=mac, name=name)
            lease["dhcp_message_evidence"] = evidence
            lease["lease_state"] = "confirmed_ack"  # Never trust a caller's classification.
            result = self.db.apply_dhcp_lease_bindings([lease])
            self.assertEqual(result["review_counts"], {reason: 1})
            self.assertEqual(self.identity(entry), (None, None))
            review_id = result["observations"][0]["review_id"]
            with self.admin.cursor() as cur:
                cur.execute("SELECT evidence FROM ipam_dhcp_reviews WHERE id=%s", (review_id,))
                saved = cur.fetchone()[0]
            self.assertEqual(saved["dhcp_message_evidence"], evidence)
            self.assertEqual(saved["source"], "source-1")

    def test_verified_ack_does_not_bless_unverified_observation(self):
        self.mapping(1, "198.51.100.0/24", "A")
        entry = self.entry("198.51.100.5")
        weak = self.lease()
        weak.pop("dhcp_message_evidence")
        for leases in ([self.lease(), weak], [weak, self.lease()]):
            result = self.db.apply_dhcp_lease_bindings(leases)
            self.assertEqual(result["review_counts"],
                             {"unconfirmed_lease": 1, "unverified_lease_group": 1})
            self.assertEqual(self.identity(entry), (None, None))

    def test_ack_requires_assigned_address_and_dhcp_client_mac_provenance(self):
        self.mapping(1, "198.51.100.0/24", "A")
        entry = self.entry("198.51.100.5")
        for field, value in (("ip_evidence_field", "client.address"),
                             ("ip_evidence_field", "zeek.dhcp.address.requested"),
                             ("mac_evidence_field", "host.mac")):
            lease = self.lease()
            lease[field] = value
            result = self.db.apply_dhcp_lease_bindings([lease])
            self.assertEqual(result["review_counts"], {"unverified_identity_source": 1})
            self.assertEqual(self.identity(entry), (None, None))

    def test_missing_and_unusable_addresses_are_retained_for_review(self):
        for ip in ("", "0.0.0.0", "224.0.0.1", "not-an-ip"):
            lease = self.lease(ip=ip)
            lease["dhcp_message_evidence"] = {}
            result = self.db.apply_dhcp_lease_bindings([lease])
            self.assertEqual(result["review_counts"], {"invalid_ip": 1})
            with self.admin.cursor() as cur:
                cur.execute("SELECT evidence FROM ipam_dhcp_reviews WHERE id=%s",
                            (result["observations"][0]["review_id"],))
                self.assertEqual(cur.fetchone()[0]["ip"], ip)

    def test_unconfirmed_evidence_queue_failure_rolls_back_confirmed_ack(self):
        self.mapping(1, "198.51.100.0/24", "A")
        entry = self.entry("198.51.100.5")
        self.entry("198.51.100.6")
        unconfirmed = self.lease(ip="198.51.100.6")
        unconfirmed["dhcp_message_evidence"] = {}
        with patch("ipam_dhcp_review.QUEUE_LIMIT", 0):
            with self.assertRaises(DhcpReviewCapacityError):
                self.db.apply_dhcp_lease_bindings([self.lease(), unconfirmed])
        self.assertEqual(self.identity(entry), (None, None))
        with self.admin.cursor() as cur:
            cur.execute("SELECT count(*) FROM audit_log")
            self.assertEqual(cur.fetchone()[0], 0)

    def test_ingest_ack_and_unknown_state_end_to_end(self):
        self.mapping(1, "198.51.100.0/24", "A")
        ack_entry = self.entry("198.51.100.5")
        unknown_entry = self.entry("198.51.100.6")
        hits = [{"_source": {"zeek.dhcp.address.assigned": f"198.51.100.{last}",
                             "zeek.dhcp.address.mac": "02:00:00:00:00:01",
                             **({"zeek.dhcp.msg_types": ["DISCOVER", "OFFER", "REQUEST", "ACK"]}
                                if last == 5 else {"dhcp": {"state": "unknown"}})}} for last in (5, 6)]
        client = type("Client", (), {})()
        client.post = AsyncMock(return_value=DhcpIngestionTests._response(hits))
        source = type("Source", (), {"name": "source-1", "source_id": 1,
            "_get_client": lambda self: client,
            "discover_schema": AsyncMock(return_value=[
                {"name": "dhcp", "data_type": "dhcp", "docs_count": 2}])})()
        manager = type("Manager", (), {"get_es_sources": lambda self: [source]})()
        result = asyncio.run(ingest_dhcp_leases(manager, self.db, max_leases=10))
        self.assertEqual(self.identity(ack_entry), ("02:00:00:00:00:01", None))
        self.assertEqual(self.identity(unknown_entry), (None, None))
        self.assertEqual(result["review_counts"], {"unconfirmed_lease": 1})
        self.assertEqual(result["observations"][0]["lease_state"], "confirmed_ack")
        self.assertEqual(result["observations"][1]["lease_state"], "unverified")
        with self.admin.cursor() as cur:
            cur.execute("SELECT evidence FROM ipam_dhcp_reviews")
            self.assertEqual(cur.fetchone()[0]["dhcp_message_evidence"], {"dhcp.state": "unknown"})
            cur.execute("SELECT details FROM audit_log WHERE action='dhcp_lease_identity_update'")
            self.assertEqual(cur.fetchone()[0]["observations"][0]["dhcp_message_evidence"],
                             {"zeek.dhcp.msg_types": ["DISCOVER", "OFFER", "REQUEST", "ACK"]})

    def test_current_mapping_is_resolved_during_transaction(self):
        self.mapping(1, "198.51.100.0/24", "A")
        a, b = self.entry("198.51.100.5", "A"), self.entry("198.51.100.5", "B")
        with self.admin.cursor() as cur:
            cur.execute("DELETE FROM ipam_discovery_location_mappings")
        self.mapping(1, "198.51.100.0/24", "B")
        result = self.db.apply_dhcp_lease_bindings([self.lease()])
        self.assertEqual(result["observations"][0]["network_location"], "B")
        self.assertEqual(self.identity(a), (None, None))
        self.assertEqual(self.identity(b), ("02:00:00:00:00:01", "host-a"))

    def test_exact_host_matching_excludes_subnet_inventory_rows(self):
        self.mapping(1, "198.51.100.0/24", "A")
        subnet = self.entry("198.51.100.0/24", "A")
        host = self.entry("198.51.100.5", "A")
        result = self.db.apply_dhcp_lease_bindings([self.lease()])
        self.assertEqual(result["matched"], 1)
        self.assertEqual(self.identity(subnet), (None, None))
        self.assertEqual(self.identity(host), ("02:00:00:00:00:01", "host-a"))

    def test_passive_freshness_requires_event_time_unique_mapping_exact_host_and_matching_mac(self):
        self.mapping(1, "198.51.100.0/24", "A")
        host = self.entry("198.51.100.5", "A", mac="02:00:00:00:00:01")
        event = {
            "ip": "198.51.100.5", "data_source_id": 1, "data_source_name": "source-1",
            "network_location": "A", "mac_address": "02:00:00:00:00:01",
            "observed_at": "2026-06-01T10:00:00Z", "provenance": "elasticsearch_event",
        }
        self.assertTrue(self.db.record_ipam_passive_observation(event)["updated"])
        conflict = dict(event, mac_address="02:00:00:00:00:02",
                        observed_at="2026-07-01T10:00:00Z")
        self.assertEqual(self.db.record_ipam_passive_observation(conflict)["reason"],
                         "identity_mismatch")
        no_time = dict(event, observed_at="2026-06-01T10:00:00")
        self.assertEqual(self.db.record_ipam_passive_observation(no_time)["reason"],
                         "unknown_observation_time")
        untrusted = dict(event, provenance="ip_only_discovery")
        self.assertEqual(self.db.record_ipam_passive_observation(untrusted)["reason"],
                         "unverified_event_evidence")
        wrong_location = dict(event, network_location="B")
        self.assertEqual(self.db.record_ipam_passive_observation(wrong_location)["reason"],
                         "location_not_unique")
        with self.admin.cursor() as cur:
            cur.execute("SELECT first_observed_at, last_observed_at FROM ipam_entries WHERE id=%s",
                        (host,))
            first, last = cur.fetchone()
        self.assertEqual(first.isoformat(), "2026-06-01T10:00:00+00:00")
        self.assertEqual(last, first)
        with self.admin.cursor() as cur:
            cur.execute("""SELECT details FROM audit_log
                           WHERE action='passive_asset_observation_update' AND target_id=%s""", (host,))
            history = cur.fetchone()[0]
        self.assertEqual(history["provenance"], "elasticsearch_event")

    def test_uniquely_mapped_review_can_fill_empty_exact_host_without_overwrite(self):
        self.entry("198.51.100.0/24", "A")
        host = self.entry("198.51.100.5", "A")
        lease = self.lease()
        lease["observed_at"] = "2026-03-01T10:00:00Z"
        result = self.db.apply_dhcp_lease_bindings([lease])
        review_id = result["observations"][0]["review_id"]
        self.assertEqual(result["review_counts"], {"unmapped_location": 1})
        self.mapping(1, "198.51.100.0/24", "A")
        with self.admin.cursor() as cur:
            cur.execute("UPDATE ipam_entries SET owner_analyst_id=2 WHERE id=%s", (host,))

        reviewer = SimpleNamespace(analyst_id=1, analyst_name="Authenticated reviewer",
                                   email="actor@example.test", is_admin=True)
        app = FastAPI()
        app.include_router(build_dhcp_review_router(self.db, lambda: reviewer))
        client = TestClient(app)
        detail = client.get(f"/api/admin/ipam/dhcp-reviews/{review_id}")
        self.assertEqual(detail.status_code, 200, detail.text)
        current = detail.json()["current"]
        self.assertEqual(current["locations"], ["A"])
        self.assertEqual([entry["id"] for entry in current["entries"]], [host])
        decision = client.post(f"/api/admin/ipam/dhcp-reviews/{review_id}/decision", json={
            "action": "apply", "version": 1, "note": "Verified synthetic DHCP evidence",
            "entry_id": host, "network_location": "A", "expected_mac": None,
            "expected_hostname": None, "fields": ["mac_address", "system_name"],
        })
        self.assertEqual(decision.status_code, 200, decision.text)
        self.assertEqual(self.identity(host), ("02:00:00:00:00:01", "host-a"))
        with self.admin.cursor() as cur:
            cur.execute("""SELECT actor_id, actor_name, details FROM audit_log
                           WHERE action='ipam_identity_changed' AND target_id=%s""", (host,))
            actor_id, actor_name, details = cur.fetchone()
        self.assertEqual((actor_id, actor_name), (1, "Authenticated reviewer"))
        self.assertEqual(details["current"]["assigned_analyst_id"], 2)

    def test_review_never_overwrites_conflicting_inventory_mac_or_hostname(self):
        self.mapping(1, "198.51.100.0/24", "A")
        host = self.entry("198.51.100.5", "A", mac="02:00:00:00:00:99",
                          name="operator-host")
        result = self.db.apply_dhcp_lease_bindings([self.lease()])
        review_id = result["observations"][0]["review_id"]
        reviewer = SimpleNamespace(analyst_id=1, analyst_name="Reviewer",
                                   email="actor@example.test", is_admin=True)
        app = FastAPI()
        app.include_router(build_dhcp_review_router(self.db, lambda: reviewer))
        client = TestClient(app)
        decision = client.post(f"/api/admin/ipam/dhcp-reviews/{review_id}/decision", json={
            "action": "apply", "version": 1, "note": "Do not replace conflict",
            "entry_id": host, "network_location": "A",
            "expected_mac": "02:00:00:00:00:99", "expected_hostname": "operator-host",
            "fields": ["mac_address", "system_name"],
        })
        self.assertEqual(decision.status_code, 409, decision.text)
        self.assertEqual(self.identity(host), ("02:00:00:00:00:99", "operator-host"))
        with self.admin.cursor() as cur:
            cur.execute("SELECT status FROM ipam_dhcp_reviews WHERE id=%s", (review_id,))
            self.assertEqual(cur.fetchone()[0], "pending")

    def test_conflict_confirmation_replaces_selected_identity_with_transactional_history(self):
        self.mapping(1, "198.51.100.0/24", "A")
        host = self.entry("198.51.100.5", "A", mac="02:00:00:00:00:99",
                          name="operator-host")
        with self.admin.cursor() as cur:
            cur.execute("""UPDATE ipam_entries SET owner_analyst_id=2,
                           first_observed_at='2026-01-01T10:00:00Z',
                           last_observed_at='2026-01-02T10:00:00Z' WHERE id=%s""", (host,))
        review_id = self.pending_review()
        client = self.review_client()
        url = f"/api/admin/ipam/dhcp-reviews/{review_id}"
        detail = client.get(url).json()
        self.assertEqual(detail["current"]["identity_conflicts"],
                         {"mac_address": True, "system_name": True})
        body = {"action": "apply", "version": 1, "note": "Verified asset replacement",
                "entry_id": host, "network_location": "A",
                "expected_mac": "02:00:00:00:00:99", "expected_hostname": "operator-host",
                "fields": ["mac_address", "system_name"]}
        no_confirmation = client.post(url + "/decision", json=body)
        self.assertEqual(no_confirmation.status_code, 409, no_confirmation.text)
        partial_replacement = client.post(url + "/decision", json={
            **body, "fields": ["mac_address"], "confirm_identity_replacement": True,
        })
        self.assertEqual(partial_replacement.status_code, 409, partial_replacement.text)
        for invalid_confirmation in ("true", 1):
            rejected = client.post(url + "/decision", json={
                **body, "confirm_identity_replacement": invalid_confirmation,
            })
            self.assertEqual(rejected.status_code, 422, rejected.text)
        self.assertEqual(self.identity(host), ("02:00:00:00:00:99", "operator-host"))
        with self.admin.cursor() as cur:
            cur.execute("SELECT first_observed_at, last_observed_at FROM ipam_entries WHERE id=%s",
                        (host,))
            self.assertEqual(cur.fetchone(), (
                datetime(2026, 1, 1, 10, 0, tzinfo=timezone.utc),
                datetime(2026, 1, 2, 10, 0, tzinfo=timezone.utc),
            ))

        body["confirm_identity_replacement"] = True
        applied = client.post(url + "/decision", json=body)
        self.assertEqual(applied.status_code, 200, applied.text)
        self.assertEqual(self.identity(host), ("02:00:00:00:00:01", "host-a"))
        self.assertEqual(applied.json()["review"]["status"], "applied")
        with self.admin.cursor() as cur:
            cur.execute("""SELECT actor_id, actor_name, details FROM audit_log
                           WHERE action='dhcp_review_identity_update' AND target_id=%s""", (host,))
            actor_id, actor_name, replacement_audit = cur.fetchone()
            cur.execute("""SELECT actor_id, actor_name, details FROM audit_log
                           WHERE action='ipam_identity_changed' AND target_id=%s""", (host,))
            history_actor_id, history_actor_name, identity_history = cur.fetchone()
            cur.execute("""SELECT first_observed_at, last_observed_at, owner_analyst_id
                           FROM ipam_entries WHERE id=%s""", (host,))
            first_seen, last_seen, assigned_analyst_id = cur.fetchone()
        self.assertIsNone(first_seen)
        self.assertIsNone(last_seen)
        self.assertEqual((actor_id, actor_name), (1, "Reviewer"))
        self.assertEqual((history_actor_id, history_actor_name), (1, "Reviewer"))
        self.assertEqual(assigned_analyst_id, 2)
        self.assertEqual(replacement_audit["before"], {
            "mac_address": "02:00:00:00:00:99", "system_name": "operator-host"})
        self.assertEqual(replacement_audit["after"], {
            "mac_address": "02:00:00:00:00:01", "system_name": "host-a"})
        self.assertEqual(replacement_audit["assigned_analyst_id"], 2)
        self.assertEqual(identity_history["current"]["assigned_analyst_id"], 2)

    def test_conflict_flags_use_apply_normalization_and_dismiss_rejects_confirmation(self):
        self.mapping(1, "198.51.100.0/24", "A")
        host = self.entry("198.51.100.5", "A", mac="02:00:00:00:00:99",
                          name="operator-host")
        review_id = self.pending_review()
        with self.admin.cursor() as cur:
            cur.execute("""UPDATE ipam_entries SET mac_address='02-00-00-00-00-01',
                           system_name=' HOST-A ' WHERE id=%s""", (host,))
            cur.execute("""UPDATE ipam_entries SET first_observed_at='2026-01-01T10:00:00Z',
                           last_observed_at='2026-01-02T10:00:00Z' WHERE id=%s""", (host,))
        client = self.review_client()
        detail = client.get(f"/api/admin/ipam/dhcp-reviews/{review_id}").json()
        self.assertEqual(detail["current"]["identity_conflicts"],
                         {"mac_address": False, "system_name": False})
        url = f"/api/admin/ipam/dhcp-reviews/{review_id}/decision"
        for confirmation in (False, True):
            response = client.post(url, json={
                "action": "dismiss", "version": 1, "note": "Reviewed",
                "confirm_identity_replacement": confirmation,
            })
            self.assertEqual(response.status_code, 422, response.text)
        self.assertEqual(client.get(f"/api/admin/ipam/dhcp-reviews/{review_id}").json()["review"]["status"],
                         "pending")
        self.assertEqual(self.identity(host), ("02-00-00-00-00-01", " HOST-A "))
        apply = client.post(f"/api/admin/ipam/dhcp-reviews/{review_id}/decision", json={
            "action": "apply", "version": 1, "note": "Normalized identity matches",
            "entry_id": host, "network_location": "A",
            "expected_mac": "02-00-00-00-00-01", "expected_hostname": " HOST-A ",
            "fields": ["mac_address", "system_name"],
        })
        self.assertEqual(apply.status_code, 200, apply.text)
        self.assertEqual(self.identity(host), ("02-00-00-00-00-01", " HOST-A "))
        with self.admin.cursor() as cur:
            cur.execute("SELECT first_observed_at, last_observed_at FROM ipam_entries WHERE id=%s",
                        (host,))
            self.assertEqual(cur.fetchone(), (
                datetime(2026, 1, 1, 10, 0, tzinfo=timezone.utc),
                datetime(2026, 1, 2, 10, 0, tzinfo=timezone.utc),
            ))

    def test_hostname_only_replacement_resets_freshness_and_records_assignee(self):
        self.mapping(1, "198.51.100.0/24", "A")
        host = self.entry("198.51.100.5", "A", mac="02:00:00:00:00:01",
                          name="operator-host")
        with self.admin.cursor() as cur:
            cur.execute("""UPDATE ipam_entries SET owner_analyst_id=2,
                           first_observed_at='2026-01-01T10:00:00Z',
                           last_observed_at='2026-01-02T10:00:00Z' WHERE id=%s""", (host,))
        review_id = self.pending_review()
        client = self.review_client()
        url = f"/api/admin/ipam/dhcp-reviews/{review_id}/decision"
        body = {"action": "apply", "version": 1, "note": "Verified hostname reuse",
                "entry_id": host, "network_location": "A",
                "expected_mac": "02:00:00:00:00:01", "expected_hostname": "operator-host",
                "fields": ["system_name"]}
        self.assertEqual(client.post(url, json=body).status_code, 409)
        body["confirm_identity_replacement"] = True
        response = client.post(url, json=body)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(self.identity(host), ("02:00:00:00:00:01", "host-a"))
        with self.admin.cursor() as cur:
            cur.execute("""SELECT actor_id, actor_name, details FROM audit_log
                           WHERE action='dhcp_review_identity_update' AND target_id=%s""", (host,))
            actor_id, actor_name, details = cur.fetchone()
            cur.execute("""SELECT first_observed_at, last_observed_at,
                                  freshness_observation_floor_at
                           FROM ipam_entries WHERE id=%s""",
                        (host,))
            first_seen, last_seen, freshness_floor = cur.fetchone()
        self.assertEqual((first_seen, last_seen), (None, None))
        self.assertIsNotNone(freshness_floor)
        self.assertEqual((actor_id, actor_name), (1, "Reviewer"))
        self.assertEqual(details["assigned_analyst_id"], 2)
        self.assertEqual(details["before"]["system_name"], "operator-host")
        self.assertEqual(details["after"]["system_name"], "host-a")
        replay = {
            "ip": "198.51.100.5", "data_source_id": 1, "network_location": "A",
            "mac_address": "02:00:00:00:00:01",
            "observed_at": "2026-06-01T10:00:00Z",
            "provenance": "elasticsearch_event",
        }
        self.assertEqual(self.db.record_ipam_passive_observation(replay)["reason"],
                         "observation_before_identity")

    def test_hostname_replacement_waits_for_queue_using_write_time_clock(self):
        self.mapping(1, "198.51.100.0/24", "A")
        host = self.entry("198.51.100.5", "A", mac="02:00:00:00:00:01",
                          name="operator-host")
        review_id = self.pending_review()
        blocker = self.connect()
        with blocker.cursor() as cur:
            lock_review_queue(cur)
        blocker_pid = blocker.get_backend_pid()
        started, worker_pid = threading.Event(), []
        db = DatabaseHandler.__new__(DatabaseHandler)
        def worker_connection():
            conn = self.connect()
            worker_pid.append(conn.get_backend_pid())
            started.set()
            return conn
        db.get_connection = worker_connection
        db.return_connection = lambda conn: conn.close()
        client = self.review_client(db)
        body = {"action": "apply", "version": 1, "note": "Waited before identity write",
                "entry_id": host, "network_location": "A",
                "expected_mac": "02:00:00:00:00:01", "expected_hostname": "operator-host",
                "fields": ["system_name"], "confirm_identity_replacement": True}
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                future = pool.submit(
                    client.post, f"/api/admin/ipam/dhcp-reviews/{review_id}/decision",
                    json=body)
                try:
                    self.assertTrue(started.wait(5))
                    deadline = time.monotonic() + 5
                    while time.monotonic() < deadline:
                        with self.admin.cursor() as cur:
                            cur.execute("SELECT %s = ANY(pg_blocking_pids(%s))",
                                        (blocker_pid, worker_pid[0]))
                            if cur.fetchone()[0]:
                                break
                        time.sleep(0.01)
                    else:
                        self.fail("Review did not wait for the queue lock")
                    time.sleep(0.2)
                    with blocker.cursor() as cur:
                        cur.execute("SELECT clock_timestamp()")
                        released_at = cur.fetchone()[0]
                    blocker.commit()
                finally:
                    blocker.rollback()
                response = future.result(timeout=5)
            self.assertEqual(response.status_code, 200, response.text)
            with self.admin.cursor() as cur:
                cur.execute("""SELECT freshness_observation_floor_at
                               FROM ipam_entries WHERE id=%s""", (host,))
                floor = cur.fetchone()[0]
            self.assertGreaterEqual(floor, released_at)
        finally:
            blocker.rollback()
            blocker.close()

    def test_decision_nowait_avoids_deadlock_with_passive_row_lock_writer(self):
        self.mapping(1, "198.51.100.0/24", "A")
        host = self.entry("198.51.100.5", "A", mac="02:00:00:00:00:99",
                          name="operator-host")
        review_id = self.pending_review()
        client = self.review_client()
        body = {"action": "apply", "version": 1, "note": "Concurrent passive update",
                "entry_id": host, "network_location": "A",
                "expected_mac": "02:00:00:00:00:99", "expected_hostname": "operator-host",
                "fields": ["mac_address", "system_name"],
                "confirm_identity_replacement": True}
        passive = self.connect()
        with passive.cursor() as cur:
            cur.execute("SELECT id FROM ipam_entries WHERE id=%s FOR UPDATE", (host,))
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                future = pool.submit(
                    client.post, f"/api/admin/ipam/dhcp-reviews/{review_id}/decision",
                    json=body)
                try:
                    response = future.result(timeout=3)
                except concurrent.futures.TimeoutError:
                    passive.rollback()
                    future.result(timeout=5)
                    self.fail("Decision waited behind a passive row lock instead of failing fast")
                self.assertEqual(response.status_code, 409, response.text)
            with passive.cursor() as cur:
                cur.execute("""UPDATE ipam_entries SET first_observed_at='2026-06-01T10:00:00Z',
                               last_observed_at='2026-06-01T10:00:00Z' WHERE id=%s""", (host,))
            passive.commit()
        finally:
            passive.rollback()
            passive.close()
        self.assertEqual(self.identity(host), ("02:00:00:00:00:99", "operator-host"))
        self.assertEqual(client.get(
            f"/api/admin/ipam/dhcp-reviews/{review_id}").json()["review"]["status"], "pending")
        response = client.post(f"/api/admin/ipam/dhcp-reviews/{review_id}/decision", json=body)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(self.identity(host), ("02:00:00:00:00:01", "host-a"))

    def test_inventory_exclusive_lock_precedes_passive_select_for_update(self):
        self.mapping(1, "198.51.100.0/24", "A")
        host = self.entry("198.51.100.5", "A", mac="02:00:00:00:00:01",
                          name="operator-host")
        review_id = self.pending_review()
        lock_key = (172801, 56321)
        blocker = self.connect()
        with blocker.cursor() as cur:
            cur.execute("SELECT pg_advisory_xact_lock(%s, %s)", lock_key)
        blocker_pid = blocker.get_backend_pid()
        with self.admin.cursor() as cur:
            cur.execute("""CREATE FUNCTION hold_dhcp_identity_audit() RETURNS trigger AS $$
                BEGIN
                    IF NEW.action='dhcp_review_identity_update' THEN
                        PERFORM pg_advisory_xact_lock(172801, 56321);
                    END IF;
                    RETURN NEW;
                END; $$ LANGUAGE plpgsql;
                CREATE TRIGGER hold_dhcp_identity_audit BEFORE INSERT ON audit_log
                FOR EACH ROW EXECUTE FUNCTION hold_dhcp_identity_audit()""")

        pids, pids_lock = [], threading.Lock()
        route_started, passive_started = threading.Event(), threading.Event()
        db = DatabaseHandler.__new__(DatabaseHandler)
        def worker_connection():
            conn = self.connect()
            with pids_lock:
                pids.append(conn.get_backend_pid())
                (route_started if len(pids) == 1 else passive_started).set()
            return conn
        db.get_connection = worker_connection
        db.return_connection = lambda conn: conn.close()
        client = self.review_client(db)
        body = {"action": "apply", "version": 1, "note": "Serialize passive observation",
                "entry_id": host, "network_location": "A",
                "expected_mac": "02:00:00:00:00:01", "expected_hostname": "operator-host",
                "fields": ["system_name"], "confirm_identity_replacement": True}
        observation = {
            "ip": "198.51.100.5", "data_source_id": 1, "network_location": "A",
            "mac_address": "02:00:00:00:00:01",
            "observed_at": "2026-06-01T10:00:00Z",
            "provenance": "elasticsearch_event",
        }
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                route_future = pool.submit(
                    client.post, f"/api/admin/ipam/dhcp-reviews/{review_id}/decision",
                    json=body)
                try:
                    self.assertTrue(route_started.wait(5))
                    route_pid = pids[0]
                    deadline = time.monotonic() + 5
                    while time.monotonic() < deadline:
                        with self.admin.cursor() as cur:
                            cur.execute("SELECT %s = ANY(pg_blocking_pids(%s))",
                                        (blocker_pid, route_pid))
                            if cur.fetchone()[0]:
                                break
                        time.sleep(0.01)
                    else:
                        self.fail("Review did not reach its held audit write")

                    passive_future = pool.submit(db.record_ipam_passive_observation, observation)
                    self.assertTrue(passive_started.wait(5))
                    passive_pid = pids[1]
                    deadline = time.monotonic() + 5
                    while time.monotonic() < deadline:
                        with self.admin.cursor() as cur:
                            cur.execute("""SELECT
                                %s = ANY(pg_blocking_pids(%s)) AND EXISTS (
                                    SELECT 1 FROM pg_locks
                                    WHERE pid=%s AND relation='ipam_entries'::regclass
                                      AND mode='RowShareLock' AND NOT granted)""",
                                (route_pid, passive_pid, passive_pid))
                            if cur.fetchone()[0]:
                                break
                        time.sleep(0.01)
                    else:
                        self.fail("Passive SELECT FOR UPDATE did not wait before acquiring row lock")
                    blocker.commit()
                finally:
                    blocker.rollback()
                self.assertEqual(route_future.result(timeout=5).status_code, 200)
                self.assertEqual(passive_future.result(timeout=5)["reason"],
                                 "observation_before_identity")
            self.assertEqual(self.identity(host), ("02:00:00:00:00:01", "host-a"))
        finally:
            blocker.rollback()
            blocker.close()
            with self.admin.cursor() as cur:
                cur.execute("DROP TRIGGER hold_dhcp_identity_audit ON audit_log")
                cur.execute("DROP FUNCTION hold_dhcp_identity_audit()")

    def test_confirmed_replacement_still_rejects_stale_identity(self):
        self.mapping(1, "198.51.100.0/24", "A")
        host = self.entry("198.51.100.5", "A", mac="02:00:00:00:00:99",
                          name="operator-host")
        review_id = self.pending_review()
        client = self.review_client()
        body = {"action": "apply", "version": 1, "note": "Verified replacement",
                "entry_id": host, "network_location": "A",
                "expected_mac": "02:00:00:00:00:99", "expected_hostname": "operator-host",
                "fields": ["mac_address", "system_name"],
                "confirm_identity_replacement": True}
        with self.admin.cursor() as cur:
            cur.execute("UPDATE ipam_entries SET system_name='changed-after-review' WHERE id=%s", (host,))
        response = client.post(f"/api/admin/ipam/dhcp-reviews/{review_id}/decision", json=body)
        self.assertEqual(response.status_code, 409, response.text)
        self.assertEqual(self.identity(host), ("02:00:00:00:00:99", "changed-after-review"))
        self.assertEqual(client.get(f"/api/admin/ipam/dhcp-reviews/{review_id}").json()["review"]["status"],
                         "pending")

    def test_inflight_mapping_mutation_fails_closed(self):
        self.mapping(1, "198.51.100.0/24", "A")
        entry = self.entry("198.51.100.5")
        conn = self.connect()
        try:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM ipam_discovery_location_mappings")
            with self.assertRaisesRegex(RuntimeError, "mappings are changing"):
                self.db.apply_dhcp_lease_bindings([self.lease()])
            self.assertEqual(self.identity(entry), (None, None))
        finally:
            conn.rollback()
            conn.close()

    def test_waiting_for_operator_update_rechecks_identity(self):
        self.mapping(1, "198.51.100.0/24", "A")
        entry = self.entry("198.51.100.5")
        conn = self.connect()
        started = threading.Event()
        worker_pid = []
        db = DatabaseHandler.__new__(DatabaseHandler)
        def worker_connection():
            worker = self.connect()
            worker_pid.append(worker.get_backend_pid())
            started.set()
            return worker
        db.get_connection = worker_connection
        db.return_connection = lambda worker: worker.close()
        try:
            with conn.cursor() as cur:
                cur.execute("UPDATE ipam_entries SET mac_address=%s WHERE id=%s",
                            ("02:00:00:00:00:99", entry))
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                future = pool.submit(db.apply_dhcp_lease_bindings, [self.lease()])
                try:
                    self.assertTrue(started.wait(5))
                    deadline = time.monotonic() + 5
                    while time.monotonic() < deadline:
                        with self.admin.cursor() as cur:
                            cur.execute("SELECT cardinality(pg_blocking_pids(%s))", (worker_pid[0],))
                            if cur.fetchone()[0]:
                                break
                        time.sleep(0.01)
                    else:
                        self.fail("DHCP application did not wait for the operator row lock")
                    conn.commit()
                finally:
                    conn.rollback()
                result = future.result(timeout=5)
            self.assertEqual(result["review_counts"], {"identity_conflict": 1})
            self.assertEqual(self.identity(entry), ("02:00:00:00:00:99", None))
        finally:
            conn.rollback()
            conn.close()

    def review_client(self, db=None):
        def admin(x_test_admin: str = Header(default="")):
            if x_test_admin != "yes":
                raise HTTPException(403, "Admin required")
            return SimpleNamespace(analyst_id=1, analyst_name="Reviewer", email="reviewer@example.test")
        app = FastAPI()
        app.include_router(build_dhcp_review_router(db or self.db, admin))
        return TestClient(app, headers={"x-test-admin": "yes"})

    def pending_review(self):
        result = self.db.apply_dhcp_lease_bindings([self.lease()])
        return result["observations"][0]["review_id"]

    def test_identical_pending_ingest_reuses_review_at_capacity_then_reopens_after_decision(self):
        lease = self.lease()
        with patch("ipam_dhcp_review.QUEUE_LIMIT", 1):
            batch = self.db.apply_dhcp_lease_bindings([lease, dict(lease)])
            first, duplicate = (item["review_id"] for item in batch["observations"])
            self.assertEqual(first, duplicate)
            again = self.db.apply_dhcp_lease_bindings([lease])
            self.assertEqual(again["observations"][0]["review_id"], first)
            changed = dict(lease, observed_at="2026-01-02T00:00:00Z")
            with self.assertRaises(DhcpReviewCapacityError):
                self.db.apply_dhcp_lease_bindings([changed])
        client = self.review_client()
        result = client.post(f"/api/admin/ipam/dhcp-reviews/{first}/decision", json={
            "action": "dismiss", "version": 1, "note": "Reviewed",
        })
        self.assertEqual(result.status_code, 200, result.text)
        reopened = self.db.apply_dhcp_lease_bindings([lease])["observations"][0]["review_id"]
        self.assertNotEqual(first, reopened)
        with self.admin.cursor() as cur:
            cur.execute("SELECT id, status FROM ipam_dhcp_reviews ORDER BY id")
            self.assertEqual(cur.fetchall(), [(first, "dismissed"), (reopened, "pending")])

    def test_pending_dedup_requires_identical_source_reason_and_evidence(self):
        base = {"outcome": "review", "reason": "synthetic", "data_source_id": 1,
                "observed_at": "2026-01-01T00:00:00Z", "ip": "198.51.100.5"}
        items = [dict(base), dict(base), dict(base, data_source_id=2),
                 dict(base, reason="different"), dict(base, observed_at="2026-01-02T00:00:00Z")]
        conn = self.connect()
        try:
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                persist_reviews(cur, items)
            conn.commit()
        finally:
            conn.close()
        ids = [item["review_id"] for item in items]
        self.assertEqual(ids[0], ids[1])
        self.assertEqual(len(set(ids)), 4)
        with self.admin.cursor() as cur:
            cur.execute("SELECT count(*) FROM ipam_dhcp_reviews")
            self.assertEqual(cur.fetchone()[0], 4)

    def test_concurrent_identical_ingests_share_one_pending_review(self):
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: self.db.apply_dhcp_lease_bindings([self.lease()]),
                                    range(2)))
        self.assertEqual(results[0]["observations"][0]["review_id"],
                         results[1]["observations"][0]["review_id"])
        with self.admin.cursor() as cur:
            cur.execute("SELECT count(*) FROM ipam_dhcp_reviews WHERE status='pending'")
            self.assertEqual(cur.fetchone()[0], 1)

    def test_remapped_source_metadata_does_not_duplicate_pending_review(self):
        first = self.pending_review()
        with self.admin.cursor() as cur:
            cur.execute("""UPDATE ipam_dhcp_reviews SET evidence =
                           jsonb_set(evidence, '{historical_source_id}', '999'::jsonb)
                           WHERE id=%s""", (first,))
        result = self.db.apply_dhcp_lease_bindings([self.lease()])
        self.assertEqual(result["observations"][0]["review_id"], first)
        with self.admin.cursor() as cur:
            cur.execute("SELECT evidence->>'historical_source_id' FROM ipam_dhcp_reviews WHERE id=%s", (first,))
            self.assertEqual(cur.fetchone()[0], "999")

    def test_missing_local_source_does_not_conflate_different_historical_sources(self):
        self.entry("198.51.100.5", mac="02:00:00:00:00:99")
        update = [("198.51.100.5", "02:00:00:00:00:01")]
        self.db.batch_update_ipam_mac_addresses(update)
        with self.admin.cursor() as cur:
            cur.execute("""UPDATE ipam_dhcp_reviews SET evidence =
                           jsonb_set(evidence, '{historical_source_id}', '999'::jsonb)""")
        self.db.batch_update_ipam_mac_addresses(update)
        with self.admin.cursor() as cur:
            cur.execute("SELECT count(*) FROM ipam_dhcp_reviews")
            self.assertEqual(cur.fetchone()[0], 2)

    def test_unlocated_review_preserves_changed_conflict_evidence(self):
        self.entry("198.51.100.5", mac="02:00:00:00:00:99")
        update = [("198.51.100.5", "02:00:00:00:00:01")]
        self.db.batch_update_ipam_mac_addresses(update)
        self.db.batch_update_ipam_mac_addresses(update)
        self.entry("198.51.100.5", location="B", mac="02:00:00:00:00:88")
        self.db.batch_update_ipam_mac_addresses(update)
        with self.admin.cursor() as cur:
            cur.execute("SELECT evidence FROM ipam_dhcp_reviews ORDER BY id")
            evidence = [row[0] for row in cur.fetchall()]
        self.assertEqual(len(evidence), 2)
        self.assertEqual(evidence[0]["candidate_locations"], ["A"])
        self.assertEqual(evidence[1]["candidate_locations"], ["A", "B"])

    def test_unlocated_conflict_is_exposed_and_dismissible_but_not_applicable(self):
        entry = self.entry("198.51.100.5", mac="02:00:00:00:00:01")
        self.db.batch_update_ipam_mac_addresses([("198.51.100.5", "02:00:00:00:00:02")])
        client = self.review_client()
        item = client.get("/api/admin/ipam/dhcp-reviews").json()["reviews"][0]
        self.assertEqual(item["reason"], "unlocated_identity_conflict")
        detail = client.get(f"/api/admin/ipam/dhcp-reviews/{item['id']}").json()
        self.assertEqual(detail["current"]["entries"], [])
        apply = {"action": "apply", "version": 1, "note": "confirm", "entry_id": entry,
                 "network_location": "A", "expected_mac": "02:00:00:00:00:01",
                 "expected_hostname": None, "fields": ["mac_address"]}
        self.assertEqual(client.post(f"/api/admin/ipam/dhcp-reviews/{item['id']}/decision", json=apply).status_code, 409)
        dismiss = {"action": "dismiss", "version": 1, "note": "investigated elsewhere"}
        self.assertEqual(client.post(f"/api/admin/ipam/dhcp-reviews/{item['id']}/decision", json=dismiss).status_code, 200)
        self.assertEqual(self.identity(entry)[0], "02:00:00:00:00:01")

    def test_queue_is_durable_and_review_apply_is_explicit(self):
        entry = self.entry("198.51.100.5")
        review_id = self.pending_review()
        client = self.review_client()
        listed = client.get("/api/admin/ipam/dhcp-reviews").json()
        self.assertEqual(listed["total"], 1)
        self.assertEqual(listed["reviews"][0]["evidence"]["reason"], "unmapped_location")
        self.assertEqual(listed["reviews"][0]["data_source_id"], 1)
        self.assertEqual(self.identity(entry), (None, None))
        self.mapping(1, "198.51.100.0/24", "A")
        detail = client.get(f"/api/admin/ipam/dhcp-reviews/{review_id}").json()
        self.assertEqual(detail["current"]["locations"], ["A"])
        self.assertEqual(detail["current"]["entries"][0]["id"], entry)
        body = {"action": "apply", "version": 1, "note": "confirmed",
                "entry_id": entry, "network_location": "A", "expected_mac": None,
                "expected_hostname": None, "fields": ["mac_address"]}
        response = client.post(f"/api/admin/ipam/dhcp-reviews/{review_id}/decision", json=body)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(self.identity(entry), ("02:00:00:00:00:01", None))
        self.assertEqual(response.json()["review"]["status"], "applied")
        self.assertEqual(response.json()["review"]["reviewer_id"], 1)
        self.assertEqual(client.post(f"/api/admin/ipam/dhcp-reviews/{review_id}/decision", json=body).status_code, 409)
        with self.admin.cursor() as cur:
            cur.execute("SELECT actor_id, details FROM audit_log WHERE action='dhcp_review_apply'")
            actor, details = cur.fetchone()
            cur.execute("SELECT target_id FROM audit_log WHERE action='dhcp_review_identity_update'")
            self.assertEqual(cur.fetchone()[0], entry)
        self.assertEqual(actor, 1)
        self.assertIsNone(details["before"]["mac_address"])

    def test_review_revalidates_location_and_inventory(self):
        self.mapping(1, "198.51.100.0/24", "A")
        entry = self.entry("198.51.100.5", mac="02:00:00:00:00:99")
        review_id = self.pending_review()
        client = self.review_client()
        body = {"action": "apply", "version": 1, "note": "confirmed", "entry_id": entry,
                "network_location": "A", "expected_mac": "02:00:00:00:00:99",
                "expected_hostname": None, "fields": ["mac_address"]}
        with self.admin.cursor() as cur:
            cur.execute("UPDATE ipam_entries SET system_name='operator' WHERE id=%s", (entry,))
        self.assertEqual(client.post(f"/api/admin/ipam/dhcp-reviews/{review_id}/decision", json=body).status_code, 409)
        body["expected_hostname"] = "operator"
        self.mapping(1, "198.51.100.0/25", "B")
        self.assertEqual(client.post(f"/api/admin/ipam/dhcp-reviews/{review_id}/decision", json=body).status_code, 409)
        self.assertEqual(self.identity(entry), ("02:00:00:00:00:99", "operator"))
        self.assertEqual(client.get(f"/api/admin/ipam/dhcp-reviews/{review_id}").json()["review"]["status"], "pending")

    def test_review_rejects_source_type_change_and_mapping_lock(self):
        self.mapping(1, "198.51.100.0/24", "A")
        entry = self.entry("198.51.100.5", mac="02:00:00:00:00:99")
        review_id = self.pending_review()
        client = self.review_client()
        body = {"action": "apply", "version": 1, "note": "confirmed", "entry_id": entry,
                "network_location": "A", "expected_mac": "02:00:00:00:00:99",
                "expected_hostname": None, "fields": ["mac_address"]}
        conn = self.connect()
        try:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM ipam_discovery_location_mappings")
            self.assertEqual(client.post(f"/api/admin/ipam/dhcp-reviews/{review_id}/decision", json=body).status_code, 409)
        finally:
            conn.rollback()
            conn.close()
        with self.admin.cursor() as cur:
            cur.execute("UPDATE external_data_sources SET source_type='postgres' WHERE id=1")
        try:
            self.assertEqual(client.post(f"/api/admin/ipam/dhcp-reviews/{review_id}/decision", json=body).status_code, 409)
            self.assertEqual(self.identity(entry), ("02:00:00:00:00:99", None))
        finally:
            with self.admin.cursor() as cur:
                cur.execute("UPDATE external_data_sources SET source_type='elasticsearch' WHERE id=1")

    def test_review_waiting_on_operator_rechecks_current_values(self):
        self.mapping(1, "198.51.100.0/24", "A")
        entry = self.entry("198.51.100.5", mac="02:00:00:00:00:99")
        review_id = self.pending_review()
        client = self.review_client()
        body = {"action": "apply", "version": 1, "note": "confirmed", "entry_id": entry,
                "network_location": "A", "expected_mac": "02:00:00:00:00:99",
                "expected_hostname": None, "fields": ["mac_address"]}
        conn = self.connect()
        try:
            with conn.cursor() as cur:
                cur.execute("UPDATE ipam_entries SET system_name='operator' WHERE id=%s", (entry,))
            busy = client.post(f"/api/admin/ipam/dhcp-reviews/{review_id}/decision", json=body)
            self.assertEqual(busy.status_code, 409, busy.text)
            conn.commit()
            stale = client.post(f"/api/admin/ipam/dhcp-reviews/{review_id}/decision", json=body)
            self.assertEqual(stale.status_code, 409, stale.text)
            self.assertEqual(self.identity(entry), ("02:00:00:00:00:99", "operator"))
        finally:
            conn.rollback()
            conn.close()

    def test_review_serializes_equivalent_host_insert_before_uniqueness_recheck(self):
        self.mapping(1, "198.51.100.0/24", "A")
        entry = self.entry("198.51.100.5", mac="02:00:00:00:00:99",
                           name="operator-host")
        review_id = self.pending_review()
        client = self.review_client()
        body = {"action": "apply", "version": 1, "note": "Check concurrent duplicate",
                "entry_id": entry, "network_location": "A",
                "expected_mac": "02:00:00:00:00:99", "expected_hostname": "operator-host",
                "fields": ["mac_address", "system_name"],
                "confirm_identity_replacement": True}
        inserter = self.connect()
        try:
            with inserter.cursor() as cur:
                # The /32 spelling is a second exact-host match but avoids the
                # schema's textual (network, location) uniqueness constraint.
                cur.execute("""INSERT INTO ipam_entries
                               (network, network_location, mac_address, system_name)
                               VALUES ('198.51.100.5/32', 'A', '02:00:00:00:00:02',
                                       'concurrent-host')""")
            busy = client.post(f"/api/admin/ipam/dhcp-reviews/{review_id}/decision",
                               json=body)
            self.assertEqual(busy.status_code, 409, busy.text)
            inserter.commit()
            ambiguous = client.post(f"/api/admin/ipam/dhcp-reviews/{review_id}/decision",
                                    json=body)
            self.assertEqual(ambiguous.status_code, 409, ambiguous.text)
            self.assertEqual(self.identity(entry), ("02:00:00:00:00:99", "operator-host"))
            self.assertEqual(
                client.get(f"/api/admin/ipam/dhcp-reviews/{review_id}").json()["review"]["status"],
                "pending")
        finally:
            inserter.rollback()
            inserter.close()

    def test_review_authorization_dismissal_and_bounded_cleanup(self):
        review_id = self.pending_review()
        client = self.review_client()
        base = f"/api/admin/ipam/dhcp-reviews/{review_id}"
        self.assertEqual(client.get(base, headers={"x-test-admin": "no"}).status_code, 403)
        self.assertEqual(client.delete(base).status_code, 409)
        self.assertEqual(client.post(base + "/decision", json={"action": "dismiss", "version": 1, "note": " "}).status_code, 422)
        self.assertEqual(client.post(base + "/decision", json={"action": "dismiss", "version": 1, "note": "reviewed"}).status_code, 200)
        with self.admin.cursor() as cur:
            cur.execute("SELECT review_key FROM ipam_dhcp_reviews WHERE id=%s", (review_id,))
            review_key = cur.fetchone()[0]
        self.assertEqual(client.delete(base).status_code, 200)
        with self.admin.cursor() as cur:
            cur.execute("SELECT review_key FROM ipam_dhcp_review_tombstones WHERE review_key=%s", (review_key,))
            self.assertEqual(cur.fetchone()[0], review_key)
            cur.execute("""SELECT details->>'_dhcp_event_key' FROM audit_log
                           WHERE action IN ('dhcp_review_dismiss', 'dhcp_review_delete') ORDER BY id""")
            keys = [row[0] for row in cur.fetchall()]
            self.assertEqual(len(keys), 2)
            self.assertEqual(len({uuid.UUID(key) for key in keys}), 2)
            cur.execute("""SELECT details->>'_dhcp_review_key' FROM audit_log
                           WHERE action='dhcp_review_delete'""")
            self.assertEqual(cur.fetchone()[0], str(review_key))
        self.assertEqual(client.get(base).status_code, 404)

    def test_tombstone_failure_rolls_back_deletion(self):
        review_id = self.pending_review()
        client = self.review_client()
        url = f"/api/admin/ipam/dhcp-reviews/{review_id}"
        self.assertEqual(client.post(url + "/decision", json={
            "action": "dismiss", "version": 1, "note": "Reviewed"}).status_code, 200)
        with self.admin.cursor() as cur:
            cur.execute("""CREATE FUNCTION reject_tombstone() RETURNS trigger AS $$
                BEGIN RAISE EXCEPTION 'synthetic tombstone failure'; END; $$ LANGUAGE plpgsql;
                CREATE TRIGGER reject_tombstone BEFORE INSERT ON ipam_dhcp_review_tombstones
                FOR EACH ROW EXECUTE FUNCTION reject_tombstone()""")
        try:
            with self.assertRaises(Exception):
                client.delete(url)
            with self.admin.cursor() as cur:
                cur.execute("SELECT status FROM ipam_dhcp_reviews WHERE id=%s", (review_id,))
                self.assertEqual(cur.fetchone()[0], "dismissed")
                cur.execute("SELECT count(*) FROM ipam_dhcp_review_tombstones")
                self.assertEqual(cur.fetchone()[0], 0)
        finally:
            with self.admin.cursor() as cur:
                cur.execute("DROP TRIGGER reject_tombstone ON ipam_dhcp_review_tombstones; DROP FUNCTION reject_tombstone()")

    def test_queue_overflow_rolls_back_inventory_and_history(self):
        self.mapping(1, "198.51.100.0/24", "A")
        entry = self.entry("198.51.100.5")
        with patch("ipam_dhcp_review.QUEUE_LIMIT", 0):
            with self.assertRaises(DhcpReviewCapacityError):
                self.db.apply_dhcp_lease_bindings([self.lease(), self.lease(ip="203.0.113.1")])
        self.assertEqual(self.identity(entry), (None, None))
        with self.admin.cursor() as cur:
            cur.execute("SELECT count(*) FROM audit_log")
            self.assertEqual(cur.fetchone()[0], 0)
            cur.execute("SELECT count(*) FROM ipam_dhcp_reviews")
            self.assertEqual(cur.fetchone()[0], 0)

    def test_queue_write_failure_rolls_back_inventory_and_history(self):
        self.mapping(1, "198.51.100.0/24", "A")
        entry = self.entry("198.51.100.5")
        with self.admin.cursor() as cur:
            cur.execute("""CREATE FUNCTION reject_review_insert() RETURNS trigger AS $$
                BEGIN RAISE EXCEPTION 'synthetic queue failure'; END; $$ LANGUAGE plpgsql;
                CREATE TRIGGER reject_review_insert BEFORE INSERT ON ipam_dhcp_reviews
                FOR EACH ROW EXECUTE FUNCTION reject_review_insert()""")
        try:
            with self.assertRaises(psycopg2.Error):
                self.db.apply_dhcp_lease_bindings([self.lease(), self.lease(ip="203.0.113.1")])
            self.assertEqual(self.identity(entry), (None, None))
            with self.admin.cursor() as cur:
                cur.execute("SELECT count(*) FROM audit_log")
                self.assertEqual(cur.fetchone()[0], 0)
        finally:
            with self.admin.cursor() as cur:
                cur.execute("DROP TRIGGER reject_review_insert ON ipam_dhcp_reviews; DROP FUNCTION reject_review_insert()")

    def test_decision_audit_failure_rolls_back_identity_and_review(self):
        entry = self.entry("198.51.100.5", mac="02:00:00:00:00:99",
                           name="operator-host")
        review_id = self.pending_review()
        self.mapping(1, "198.51.100.0/24", "A")
        with self.admin.cursor() as cur:
            cur.execute("""CREATE FUNCTION reject_decision_audit() RETURNS trigger AS $$
                BEGIN IF NEW.action='dhcp_review_identity_update' THEN
                    RAISE EXCEPTION 'synthetic review audit failure'; END IF; RETURN NEW;
                END; $$ LANGUAGE plpgsql;
                CREATE TRIGGER reject_decision_audit BEFORE INSERT ON audit_log
                FOR EACH ROW EXECUTE FUNCTION reject_decision_audit()""")
        try:
            client = self.review_client()
            body = {"action": "apply", "version": 1, "note": "confirmed replacement",
                    "entry_id": entry, "network_location": "A",
                    "expected_mac": "02:00:00:00:00:99",
                    "expected_hostname": "operator-host",
                    "fields": ["mac_address", "system_name"],
                    "confirm_identity_replacement": True}
            with self.assertRaises(psycopg2.Error):
                client.post(f"/api/admin/ipam/dhcp-reviews/{review_id}/decision", json=body)
            self.assertEqual(self.identity(entry), ("02:00:00:00:00:99", "operator-host"))
            self.assertEqual(client.get(f"/api/admin/ipam/dhcp-reviews/{review_id}").json()["review"]["status"], "pending")
            with self.admin.cursor() as cur:
                cur.execute("SELECT count(*) FROM audit_log WHERE action='dhcp_review_apply'")
                self.assertEqual(cur.fetchone()[0], 0)
        finally:
            with self.admin.cursor() as cur:
                cur.execute("DROP TRIGGER reject_decision_audit ON audit_log; DROP FUNCTION reject_decision_audit()")

    def test_two_reviewers_cannot_decide_the_same_item(self):
        review_id = self.pending_review()
        client = self.review_client()
        url = f"/api/admin/ipam/dhcp-reviews/{review_id}/decision"
        body = {"action": "dismiss", "version": 1, "note": "reviewed"}
        barrier = threading.Barrier(2)
        def decide():
            barrier.wait(timeout=5)
            return client.post(url, json=body).status_code
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(decide) for _ in range(2)]
            self.assertEqual(sorted(f.result(timeout=10) for f in futures), [200, 409])

    def test_audit_failure_rolls_back_all_identity_changes(self):
        self.mapping(1, "198.51.100.0/24", "A")
        a, b = self.entry("198.51.100.5"), self.entry("198.51.100.6")
        with self.admin.cursor() as cur:
            cur.execute("""CREATE FUNCTION reject_second_audit() RETURNS trigger AS $$
                BEGIN IF NEW.target_name='198.51.100.6' THEN RAISE EXCEPTION 'synthetic audit failure';
                END IF; RETURN NEW; END; $$ LANGUAGE plpgsql;
                CREATE TRIGGER reject_second_audit BEFORE INSERT ON audit_log
                FOR EACH ROW EXECUTE FUNCTION reject_second_audit()""")
        try:
            with self.assertRaises(psycopg2.Error):
                self.db.apply_dhcp_lease_bindings([self.lease(), self.lease(ip="198.51.100.6")])
            self.assertEqual(self.identity(a), (None, None))
            self.assertEqual(self.identity(b), (None, None))
            with self.admin.cursor() as cur:
                cur.execute("SELECT COUNT(*) FROM audit_log")
                self.assertEqual(cur.fetchone()[0], 0)
        finally:
            with self.admin.cursor() as cur:
                cur.execute("DROP TRIGGER reject_second_audit ON audit_log; DROP FUNCTION reject_second_audit()")

    def test_empty_input_is_noop(self):
        self.assertEqual(self.db.apply_dhcp_lease_bindings([])["observations"], [])


if __name__ == "__main__":
    unittest.main()
