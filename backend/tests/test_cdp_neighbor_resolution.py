"""Regression tests for CDP neighbor resolution guard.

CDP's cdpCacheDeviceId is frequently a serial number rather than a hostname, so
matching a CDP neighbor by name or chassis alone can silently cross-link the
wrong device. These tests lock in the behavior that:

  * CDP neighbors only produce a *confirmed* physical link when IP-verified.
  * CDP name-only / chassis-only matches are downgraded to candidates.
  * LLDP (which reports real hostnames/chassis) keeps name/chassis resolution.
"""

import unittest

from ipam_advanced_service import IPAMAdvancedService


class _FakeDB:
    """Minimal DB stub capturing the two persistence calls we care about."""

    def __init__(self):
        self.links = []
        self.candidates = []

    def upsert_physical_link(self, **kwargs):
        self.links.append(kwargs)
        return True

    def upsert_ipam_device_candidate(self, **kwargs):
        self.candidates.append(kwargs)
        return True


def _make_service():
    svc = IPAMAdvancedService.__new__(IPAMAdvancedService)
    svc.db = _FakeDB()
    return svc


# Resolver maps: entry id 2 = "coreswitch" at 10.0.0.2 (MAC AA:BB:CC:DD:EE:FF)
_RESOLVER = {
    "by_name": {"coreswitch": 2, "sn3000-k30-1": 2},
    "by_ip": {"10.0.0.2": 2},
    "by_mac": {"AA:BB:CC:DD:EE:FF": 2},
}


class CdpNeighborResolutionTests(unittest.TestCase):
    def test_cdp_ip_verified_creates_confirmed_link(self):
        svc = _make_service()
        neighbor = {
            "protocol": "cdp",
            "remote_system": "SN3000-K30-1",  # serial, not a hostname
            "remote_ip": "10.0.0.2",
            "remote_port": "Gig0/1",
            "local_port": "Gig0/24",
        }
        created = svc._persist_neighbor_link(1, neighbor, _RESOLVER)
        self.assertTrue(created)
        self.assertEqual(len(svc.db.links), 1)
        self.assertEqual(svc.db.links[0]["dst_ipam_entry_id"], 2)
        self.assertEqual(svc.db.links[0]["evidence_type"], "cdp")
        self.assertEqual(svc.db.candidates, [])

    def test_cdp_name_only_does_not_crosslink(self):
        """CDP device_id matching a system_name must NOT create a confirmed link."""
        svc = _make_service()
        neighbor = {
            "protocol": "cdp",
            "remote_system": "coreswitch",  # matches by_name but no IP to verify
            "remote_ip": "",
            "remote_port": "Gig0/1",
            "local_port": "Gig0/24",
        }
        created = svc._persist_neighbor_link(1, neighbor, _RESOLVER)
        self.assertFalse(created)
        self.assertEqual(svc.db.links, [])

    def test_cdp_serial_matching_name_map_is_not_confirmed(self):
        """A serial that happens to be in by_name must not fabricate a link."""
        svc = _make_service()
        neighbor = {
            "protocol": "cdp",
            "remote_system": "SN3000-K30-1",  # present in by_name but unverified
            "remote_ip": "",
            "remote_port": "Gig0/1",
            "local_port": "Gig0/24",
        }
        created = svc._persist_neighbor_link(1, neighbor, _RESOLVER)
        self.assertFalse(created)
        self.assertEqual(svc.db.links, [])

    def test_cdp_with_unresolved_ip_becomes_candidate(self):
        """CDP neighbor with an IP we don't know yet is retained as a candidate."""
        svc = _make_service()
        neighbor = {
            "protocol": "cdp",
            "remote_system": "SN9999-EDGE",
            "remote_ip": "10.9.9.9",  # not in by_ip
            "remote_platform": "cisco router",
            "remote_port": "Gig0/1",
            "local_port": "Gig0/24",
        }
        created = svc._persist_neighbor_link(1, neighbor, _RESOLVER)
        self.assertFalse(created)
        self.assertEqual(svc.db.links, [])
        self.assertEqual(len(svc.db.candidates), 1)
        cand = svc.db.candidates[0]
        self.assertEqual(cand["host"], "10.9.9.9")
        self.assertEqual(cand["device_type"], "Router")
        self.assertEqual(cand["evidence"]["protocol"], "cdp")

    def test_lldp_name_match_still_creates_link(self):
        """LLDP reports real hostnames, so name resolution stays enabled."""
        svc = _make_service()
        neighbor = {
            "protocol": "lldp",
            "remote_system": "coreswitch",
            "remote_ip": "",
            "remote_port": "Gi1/0/1",
            "local_port": "Gi1/0/24",
        }
        created = svc._persist_neighbor_link(1, neighbor, _RESOLVER)
        self.assertTrue(created)
        self.assertEqual(len(svc.db.links), 1)
        self.assertEqual(svc.db.links[0]["dst_ipam_entry_id"], 2)
        self.assertEqual(svc.db.links[0]["evidence_type"], "lldp")

    def test_lldp_chassis_match_still_creates_link(self):
        svc = _make_service()
        neighbor = {
            "protocol": "lldp",
            "remote_system": "",
            "remote_ip": "",
            "remote_chassis_id": "aa:bb:cc:dd:ee:ff",
            "remote_port": "Gi1/0/1",
            "local_port": "Gi1/0/24",
        }
        created = svc._persist_neighbor_link(1, neighbor, _RESOLVER)
        self.assertTrue(created)
        self.assertEqual(len(svc.db.links), 1)
        self.assertEqual(svc.db.links[0]["dst_ipam_entry_id"], 2)


if __name__ == "__main__":
    unittest.main()
