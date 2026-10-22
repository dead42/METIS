"""Regression tests for routing-evidence persistence.

Routes were previously collected (both via SNMP walk and config parsing) and
only ever counted for the pull/scan summary -- no code path persisted a
physical link with evidence_type="routing", even though ipam_topology_layers's
_l3_graph() specifically looks for that evidence type to render L3 routing
adjacency. These tests lock in that:

  * A route whose next hop resolves to a known IPAM entry produces a
    confirmed ``routing`` physical link.
  * Unresolved next hops (external gateways, unknown hosts) are skipped
    rather than guessed -- no candidate is fabricated for routes (unlike
    neighbor discovery, a route's "far end" is an IP the device already
    knows how to reach, not a newly discovered device).
  * A next hop equal to the observing device itself is not linked back to
    itself.
  * Routes sharing the same resolvable next hop are de-duplicated into a
    single link.
"""

import unittest

from ipam_advanced_service import IPAMAdvancedService


class _FakeDB:
    """Minimal DB stub capturing the physical-link persistence call."""

    def __init__(self):
        self.links = []

    def upsert_physical_link(self, **kwargs):
        self.links.append(kwargs)
        return len(self.links)


def _make_service():
    svc = IPAMAdvancedService.__new__(IPAMAdvancedService)
    svc.db = _FakeDB()
    return svc


# entry id 2 = 10.0.0.2 (a known router/next-hop in IPAM)
_RESOLVER = {"by_name": {}, "by_ip": {"10.0.0.2": 2}, "by_mac": {}}


class RouteLinkPersistenceTests(unittest.TestCase):
    def test_resolved_next_hop_creates_routing_link(self):
        svc = _make_service()
        routes = [{"destination": "192.168.1.0/24", "next_hop": "10.0.0.2", "interface": "eth0"}]
        written = svc._persist_route_links(1, routes, _RESOLVER, source="config")
        self.assertEqual(written, 1)
        self.assertEqual(len(svc.db.links), 1)
        link = svc.db.links[0]
        self.assertEqual(link["src_ipam_entry_id"], 1)
        self.assertEqual(link["dst_ipam_entry_id"], 2)
        self.assertEqual(link["evidence_type"], "routing")
        self.assertTrue(link["active"])
        self.assertEqual(link["metadata"]["next_hop"], "10.0.0.2")
        self.assertEqual(link["metadata"]["destination"], "192.168.1.0/24")
        self.assertEqual(link["metadata"]["source"], "config")

    def test_unresolved_next_hop_is_skipped_without_fabricating_a_candidate(self):
        svc = _make_service()
        routes = [{"destination": "0.0.0.0/0", "next_hop": "203.0.113.1", "interface": "wan0"}]
        written = svc._persist_route_links(1, routes, _RESOLVER)
        self.assertEqual(written, 0)
        self.assertEqual(svc.db.links, [])

    def test_null_next_hop_is_skipped(self):
        svc = _make_service()
        routes = [{"destination": "10.0.0.0/8", "next_hop": "0.0.0.0", "interface": "eth0"}]
        written = svc._persist_route_links(1, routes, _RESOLVER)
        self.assertEqual(written, 0)
        self.assertEqual(svc.db.links, [])

    def test_next_hop_pointing_at_self_is_not_linked(self):
        svc = _make_service()
        resolver = {"by_name": {}, "by_ip": {"10.0.0.2": 2}, "by_mac": {}}
        routes = [{"destination": "10.0.0.0/24", "next_hop": "10.0.0.2", "interface": "eth0"}]
        # local_entry_id == resolved remote id (device routing to itself): no link.
        written = svc._persist_route_links(2, routes, resolver)
        self.assertEqual(written, 0)
        self.assertEqual(svc.db.links, [])

    def test_duplicate_next_hops_are_deduplicated(self):
        svc = _make_service()
        routes = [
            {"destination": "192.168.1.0/24", "next_hop": "10.0.0.2", "interface": "eth0"},
            {"destination": "192.168.2.0/24", "next_hop": "10.0.0.2", "interface": "eth0"},
        ]
        written = svc._persist_route_links(1, routes, _RESOLVER)
        self.assertEqual(written, 1)
        self.assertEqual(len(svc.db.links), 1)

    def test_empty_routes_returns_zero(self):
        svc = _make_service()
        self.assertEqual(svc._persist_route_links(1, [], _RESOLVER), 0)


if __name__ == "__main__":
    unittest.main()
