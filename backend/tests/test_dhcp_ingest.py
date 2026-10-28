"""Tests for DHCP lease ingestion bindings.

Runs against the real database in-container. The behavioural rule under test:
MAC is authoritative and always overwritten, but an operator-assigned hostname is
never clobbered by a DHCP-supplied one.
"""

import pathlib
import sys
import unittest
import uuid
from unittest.mock import AsyncMock

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from database import DatabaseHandler
from ipam_discovery_service import _normalize_lease_mac, ingest_dhcp_leases


class LeaseMacNormalizationTests(unittest.TestCase):
    def test_normalizes_common_forms(self):
        self.assertEqual(_normalize_lease_mac("aa:bb:cc:dd:ee:ff"), "AA:BB:CC:DD:EE:FF")
        self.assertEqual(_normalize_lease_mac("aabb.ccdd.eeff"), "AA:BB:CC:DD:EE:FF")
        self.assertEqual(_normalize_lease_mac("AA-BB-CC-DD-EE-FF"), "AA:BB:CC:DD:EE:FF")

    def test_rejects_unparseable(self):
        self.assertEqual(_normalize_lease_mac("nope"), "")
        self.assertEqual(_normalize_lease_mac(""), "")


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
            "_get_client": lambda self: client,
            "discover_schema": AsyncMock(return_value=[
                {"name": "large-zeek-conn", "data_type": "network_connections", "docs_count": 9000000},
                {"name": "zeek-dhcp", "data_type": "network_metadata", "docs_count": 10},
                {"name": "another-dhcp", "data_type": "dhcp", "docs_count": 5},
            ]),
        })()
        applied_leases = []
        db = type("Database", (), {})()
        db.apply_dhcp_lease_bindings = lambda leases, fill_hostnames: (
            applied_leases.extend(leases) or {
                "matched": len(leases), "macs_updated": 1, "hostnames_filled": 2,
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

    async def test_pages_within_global_limit_and_does_not_use_requested_address(self):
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
            "_get_client": lambda self: client,
            "discover_schema": AsyncMock(return_value=[
                {"name": "combined-zeek", "data_type": "network_metadata", "docs_count": 1000},
            ]),
        })()
        applied_leases = []
        db = type("Database", (), {})()
        db.apply_dhcp_lease_bindings = lambda leases, fill_hostnames: {
            "matched": len(leases), "macs_updated": len(leases), "hostnames_filled": 0,
        } if not applied_leases.extend(leases) else None
        manager = type("Manager", (), {"get_es_sources": lambda self: [source]})()

        result = await ingest_dhcp_leases(manager, db, max_leases=501)

        self.assertEqual(client.post.await_count, 2)
        self.assertEqual(result["leases_found"], 500)
        self.assertEqual(client.post.await_args_list[0].kwargs["json"]["size"], 500)
        self.assertEqual(client.post.await_args_list[1].kwargs["json"]["from"], 500)
        self.assertNotIn("203.0.113.250", {lease["ip"] for lease in applied_leases})


class DhcpLeaseBindingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.db = DatabaseHandler()
        cls.location = f"dhcp-test-{uuid.uuid4().hex[:8]}"
        cls.entry_ids = []

    @classmethod
    def tearDownClass(cls):
        for entry_id in cls.entry_ids:
            cls.db.delete_ipam_entry(entry_id)

    def _make_entry(self, ip, system_name=None):
        entry_id = self.db.create_ipam_entry(
            network=ip,
            network_location=self.location,
            system_name=system_name,
            analyst_name="dhcp-test",
        )
        self.assertIsNotNone(entry_id)
        self.entry_ids.append(entry_id)
        return entry_id

    def test_mac_is_applied_to_matching_entry(self):
        ip = "198.51.100.11"
        entry_id = self._make_entry(ip)
        result = self.db.apply_dhcp_lease_bindings([
            {"ip": ip, "mac": "AA:BB:CC:00:11:22", "hostname": "leased-host"}
        ])
        self.assertEqual(result["macs_updated"], 1)
        entry = self.db.get_ipam_entry(entry_id)
        self.assertEqual(entry["mac_address"], "AA:BB:CC:00:11:22")

    def test_hostname_fills_only_when_blank(self):
        blank_ip = "198.51.100.12"
        named_ip = "198.51.100.13"
        blank_id = self._make_entry(blank_ip)
        named_id = self._make_entry(named_ip, system_name="operator-assigned-name")

        self.db.apply_dhcp_lease_bindings([
            {"ip": blank_ip, "mac": "AA:BB:CC:00:11:33", "hostname": "dhcp-name-1"},
            {"ip": named_ip, "mac": "AA:BB:CC:00:11:44", "hostname": "dhcp-name-2"},
        ])

        self.assertEqual(self.db.get_ipam_entry(blank_id)["system_name"], "dhcp-name-1")
        # Operator-assigned names must survive DHCP ingestion.
        self.assertEqual(self.db.get_ipam_entry(named_id)["system_name"], "operator-assigned-name")

    def test_fill_hostnames_disabled_skips_names_but_keeps_macs(self):
        ip = "198.51.100.14"
        entry_id = self._make_entry(ip)
        self.db.apply_dhcp_lease_bindings(
            [{"ip": ip, "mac": "AA:BB:CC:00:11:55", "hostname": "should-not-apply"}],
            fill_hostnames=False,
        )
        entry = self.db.get_ipam_entry(entry_id)
        self.assertEqual(entry["mac_address"], "AA:BB:CC:00:11:55")
        self.assertIn(entry["system_name"], (None, ""))

    def test_unmatched_lease_is_counted_but_harmless(self):
        result = self.db.apply_dhcp_lease_bindings([
            {"ip": "203.0.113.254", "mac": "AA:BB:CC:99:99:99", "hostname": "ghost"}
        ])
        self.assertEqual(result["matched"], 0)
        self.assertEqual(result["macs_updated"], 0)

    def test_empty_input_is_noop(self):
        self.assertEqual(
            self.db.apply_dhcp_lease_bindings([]),
            {"macs_updated": 0, "hostnames_filled": 0, "matched": 0},
        )

    def test_reapplying_same_mac_does_not_double_count(self):
        ip = "198.51.100.15"
        self._make_entry(ip)
        lease = [{"ip": ip, "mac": "AA:BB:CC:00:11:66", "hostname": None}]
        first = self.db.apply_dhcp_lease_bindings(lease)
        second = self.db.apply_dhcp_lease_bindings(lease)
        self.assertEqual(first["macs_updated"], 1)
        # Unchanged MAC must not report a spurious update on re-ingest.
        self.assertEqual(second["macs_updated"], 0)


if __name__ == "__main__":
    unittest.main()
