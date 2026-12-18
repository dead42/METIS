import pathlib
import sys
import unittest
from types import SimpleNamespace

from fastapi.testclient import TestClient

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from ipam_topology_layers import build_layered_topology
import main as app_main


class TopologyLayerProjectionTests(unittest.TestCase):
    def setUp(self):
        self.entries = [
            {"id": 1, "network": "10.0.0.1", "system_name": "core-switch", "device_type": "Switch", "vlan": 10},
            {"id": 2, "network": "10.0.0.2", "system_name": "api-server", "device_type": "Server", "vlan": 10},
            {"id": 3, "network": "10.0.0.0/24", "system_name": "production"},
        ]
        self.physical_links = [{
            "src_ipam_entry_id": 1, "dst_ipam_entry_id": 2, "src_interface": "Gi1/0/1",
            "dst_interface": "eth0", "evidence_type": "lldp", "confidence": 0.95,
            "first_seen": "2026-08-01T00:00:00Z", "last_seen": "2026-08-18T00:00:00Z",
        }]
        self.interfaces = [{"parent_entry_id": 1, "interface_name": "Gi1/0/1", "vlan": 10}]
        self.topology = {"timestamp": "2026-08-18T00:00:00Z", "links": [{
            "source": "10.0.0.1", "target": "10.0.0.2", "layer": "traffic",
            "evidence_type": "observed", "confidence": 0.8, "connections": 12,
            "protocols": ["tcp"], "ports": [443], "services": ["https"], "evidence_sources": ["zeek"],
        }]}

    def test_each_layer_returns_a_read_only_graph_with_evidence_metadata(self):
        for layer in ("l1", "l2", "l3", "l4", "l7"):
            with self.subTest(layer=layer):
                result = build_layered_topology(layer, self.entries, self.physical_links, self.interfaces, self.topology)
                self.assertEqual(result["layer"], layer)
                self.assertTrue(result["meta"]["read_only"])
                self.assertIsInstance(result["nodes"], list)
                self.assertIsInstance(result["links"], list)
                self.assertIn("empty_state", result["meta"])
                for link in result["links"]:
                    self.assertIn("evidence_type", link)
                    self.assertIn("confidence", link)
                    self.assertIn("ipam_entry_ids", link)

    def test_l4_and_l7_preserve_inventory_without_observed_pair_evidence(self):
        for layer in ("l4", "l7"):
            with self.subTest(layer=layer):
                result = build_layered_topology(layer, self.entries, self.physical_links, self.interfaces, {})
                self.assertEqual({node["id"] for node in result["nodes"]}, {"entry:1", "entry:2", "entry:3"})
                self.assertEqual(result["links"], [])

    def test_l4_rejects_layerless_inferred_adjacency_and_projects_scan_exposure(self):
        topology = {"links": [{
            "source": "10.0.0.1", "target": "10.0.0.2", "evidence_type": "inferred",
        }]}
        entries = [dict(self.entries[0], discovered_open_ports=[443], last_active_scan_at="2026-08-18T01:00:00Z"), self.entries[1]]

        result = build_layered_topology("l4", entries, [], [], topology)

        self.assertEqual(result["meta"]["evidence_status"], "scan_derived_exposure")
        self.assertEqual(len(result["links"]), 1)
        self.assertEqual(result["links"][0]["source"], "entry:1")
        self.assertTrue(result["links"][0]["target"].startswith("scan-service:"))
        self.assertEqual(result["links"][0]["evidence_type"], "scan_observed")
        self.assertEqual(result["links"][0]["provenance"], "inferred_service_exposure")

    def test_l4_rejects_layerless_observed_inferred_adjacency(self):
        topology = {"links": [{
            "source": "10.0.0.1", "target": "10.0.0.2", "evidence_type": "inferred", "observed": True,
        }]}

        result = build_layered_topology("l4", self.entries, [], [], topology)

        self.assertEqual(result["links"], [])
        self.assertEqual(result["meta"]["evidence_status"], "inventory_only")

    def test_l3_normalizes_subnet_node_and_membership_target_ids(self):
        entries = [
            {"id": 1, "network": "10.0.0.1", "system_name": "host"},
            {"id": 2, "network": "10.0.0.1/24", "system_name": "subnet"},
        ]

        result = build_layered_topology("l3", entries, [], [], {})

        subnet_nodes = [node for node in result["nodes"] if node["kind"] == "subnet"]
        membership_links = [link for link in result["links"] if link["evidence_type"] == "ipam_subnet_membership"]
        self.assertEqual([node["id"] for node in subnet_nodes], ["subnet:10.0.0.0/24"])
        self.assertEqual(membership_links[0]["target"], "subnet:10.0.0.0/24")

    def test_l3_indexed_membership_preserves_first_listed_overlapping_subnet(self):
        entries = [
            {"id": 1, "network": "10.0.0.0/16", "system_name": "broader"},
            {"id": 2, "network": "10.0.1.0/24", "system_name": "narrower"},
            {"id": 3, "network": "10.0.1.7", "system_name": "host"},
        ]

        result = build_layered_topology("l3", entries, [], [], {})

        membership = next(link for link in result["links"] if link["ipam_entry_ids"][0] == 3)
        self.assertEqual(membership["target"], "subnet:10.0.0.0/16")

    def test_l7_scan_exposure_does_not_create_host_to_host_edges(self):
        entries = [dict(self.entries[0], discovered_open_ports=[{"port": 8080, "service": "web-admin"}])]

        result = build_layered_topology("l7", entries, [], [], {})

        self.assertEqual(len(result["links"]), 1)
        self.assertEqual(result["links"][0]["ipam_entry_ids"], [1])
        self.assertEqual(result["links"][0]["evidence_type"], "scan_observed")
        self.assertNotEqual(result["links"][0]["source"], result["links"][0]["target"])

    def test_l7_repeated_service_merges_node_provenance_and_keeps_pair_evidence(self):
        entries = self.entries + [{"id": 4, "network": "10.0.0.4", "system_name": "web-server"}]
        topology = {"links": [
            {"source": "10.0.0.1", "target": "10.0.0.2", "layer": "traffic", "services": ["https"], "evidence_sources": ["zeek"]},
            {"source": "10.0.0.4", "target": "10.0.0.2", "layer": "traffic", "services": ["https"], "evidence_sources": ["suricata"]},
        ]}

        result = build_layered_topology("l7", entries, [], [], topology)

        https_node = next(node for node in result["nodes"] if node["id"] == "service:https")
        self.assertEqual(https_node["ipam_entry_ids"], [1, 2, 4])
        self.assertEqual(https_node["source_evidence"], ["suricata", "zeek"])
        self.assertEqual(
            {tuple(link["ipam_entry_ids"]) for link in result["links"]},
            {(1, 2), (4, 2)},
        )

    def test_traffic_projection_keeps_first_entry_for_duplicate_network(self):
        duplicate_entries = [
            {"id": 1, "network": "10.0.0.1", "system_name": "first"},
            {"id": 9, "network": "10.0.0.1", "system_name": "duplicate"},
            {"id": 2, "network": "10.0.0.2", "system_name": "peer"},
        ]
        topology = {"links": [{
            "source": "10.0.0.1", "target": "10.0.0.2", "layer": "traffic", "evidence_type": "observed",
        }]}

        result = build_layered_topology("l4", duplicate_entries, [], [], topology)

        self.assertEqual(result["links"][0]["ipam_entry_ids"], [1, 2])

    def test_l1_excludes_routing_evidence_while_l3_uses_it(self):
        routing_link = {
            "src_ipam_entry_id": 1, "dst_ipam_entry_id": 2, "evidence_type": "routing", "confidence": 0.8,
        }

        l1_result = build_layered_topology("l1", self.entries, [routing_link], self.interfaces, self.topology)
        l3_result = build_layered_topology("l3", self.entries, [routing_link], self.interfaces, self.topology)

        self.assertEqual(l1_result["nodes"], [])
        self.assertEqual(l1_result["links"], [])
        routing_links = [link for link in l3_result["links"] if link["evidence_type"] == "routing"]
        self.assertEqual(len(routing_links), 1)

    def test_l1_is_empty_when_only_inferred_l2_evidence_exists(self):
        inferred_link = {
            "src_ipam_entry_id": 1, "dst_ipam_entry_id": 2, "evidence_type": "fdb_inferred", "confidence": 0.6,
        }

        result = build_layered_topology("l1", self.entries, [inferred_link], self.interfaces, self.topology)

        self.assertEqual(result["nodes"], [])
        self.assertEqual(result["links"], [])

    def test_inferred_evidence_cannot_be_promoted_by_physical_layer_label(self):
        inferred_link = {
            "src_ipam_entry_id": 1, "dst_ipam_entry_id": 2,
            "evidence_type": "fdb_inferred", "link_layer": "physical", "confidence": 0.6,
        }

        l1 = build_layered_topology("l1", self.entries, [inferred_link], self.interfaces, self.topology)
        l2 = build_layered_topology("l2", self.entries, [inferred_link], self.interfaces, self.topology)

        self.assertEqual(l1["links"], [])
        self.assertEqual(len(l2["links"]), 1)
        self.assertTrue(l2["links"][0]["inferred"])

    def test_l1_projects_unresolved_topology_candidate_without_ipam_target(self):
        candidate = {
            "id": 12, "host": "0.0.0.0", "name": "SN3000-K30-1", "device_type": "Switch",
            "confidence": 0.7, "source": "topology_neighbor", "status": "new",
            "evidence": {"protocol": "cdp", "local_entry_id": 1, "local_port": "Gi1/0/24", "remote_port": "vmnic0"},
            "first_seen": "2026-08-18T00:00:00Z", "last_seen": "2026-08-18T01:00:00Z",
        }

        result = build_layered_topology("l1", self.entries, [], [], {}, [candidate])

        node = next(item for item in result["nodes"] if item["id"] == "candidate:12")
        link = next(item for item in result["links"] if item["target"] == "candidate:12")
        self.assertEqual(node["kind"], "unresolved_neighbor")
        self.assertEqual(node["source"], "topology_candidate")
        self.assertEqual(node["evidence_type"], "cdp")
        self.assertEqual(link["source"], "entry:1")
        self.assertEqual(link["ipam_entry_ids"], [1])
        self.assertTrue(link["inferred"])
        self.assertTrue(link["dashed"])
        self.assertEqual(result["meta"]["evidence_status"], "observed_with_unresolved_candidates")


class TopologyLayerEndpointTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(app_main.app)

    def setUp(self):
        self.entries = [{"id": 1, "network": "10.0.0.1", "system_name": "switch"}, {"id": 2, "network": "10.0.0.2", "system_name": "server"}]
        self._original_session = app_main.Session.get_session
        self._original_entries = app_main.db.get_all_ipam_entries_basic
        self._original_links = app_main.db.get_physical_links
        self._original_interfaces = app_main.db.get_all_device_interfaces
        self._original_candidates = app_main.db.get_recent_topology_neighbor_candidates
        self._original_scan = app_main.run_topology_scan
        app_main.Session.get_session = staticmethod(lambda token: SimpleNamespace(is_admin=False) if token == "test-token" else None)
        app_main.db.get_all_ipam_entries_basic = lambda **_kwargs: self.entries
        app_main.db.get_physical_links = lambda **_kwargs: []
        app_main.db.get_all_device_interfaces = lambda **_kwargs: []
        app_main.db.get_recent_topology_neighbor_candidates = lambda: []

        async def topology_scan(*_args, **_kwargs):
            return {"links": []}

        app_main.run_topology_scan = topology_scan

    def tearDown(self):
        app_main.Session.get_session = self._original_session
        app_main.db.get_all_ipam_entries_basic = self._original_entries
        app_main.db.get_physical_links = self._original_links
        app_main.db.get_all_device_interfaces = self._original_interfaces
        app_main.db.get_recent_topology_neighbor_candidates = self._original_candidates
        app_main.run_topology_scan = self._original_scan

    def test_authenticated_users_can_read_all_layer_projections(self):
        for layer in ("l1", "l2", "l3", "l4", "l7"):
            with self.subTest(layer=layer):
                response = self.client.get("/api/ipam/topology/layers", params={"layer": layer}, cookies={"session_token": "test-token"})
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.json()["layer"], layer)
                self.assertTrue(response.json()["meta"]["read_only"])

    def test_invalid_layer_is_rejected(self):
        response = self.client.get("/api/ipam/topology/layers", params={"layer": "l5"}, cookies={"session_token": "test-token"})
        self.assertEqual(response.status_code, 400)

    def test_expansion_requires_authentication_and_valid_seed(self):
        unauthenticated = self.client.get("/api/ipam/topology/expand", params={"seed_ip": "10.0.0.1"})
        invalid_seed = self.client.get("/api/ipam/topology/expand", params={"seed_ip": "invalid"}, cookies={"session_token": "test-token"})

        self.assertEqual(unauthenticated.status_code, 401)
        self.assertEqual(invalid_seed.status_code, 400)

    def test_expansion_rejects_neighbor_budget_above_bound(self):
        response = self.client.get("/api/ipam/topology/expand", params={
            "seed_ip": "10.0.0.1", "max_neighbors": 51,
        }, cookies={"session_token": "test-token"})

        self.assertEqual(response.status_code, 400)

    def test_expansion_returns_observed_results_for_authenticated_user(self):
        original_expansion = app_main.expand_topology_neighbors

        async def expansion(*_args, **kwargs):
            return {"seed": kwargs.get("seed_ip", "10.0.0.1"), "nodes": [], "links": [],
                    "complete": True, "truncated": False, "sources": [], "warning": None}

        app_main.expand_topology_neighbors = expansion
        try:
            response = self.client.get("/api/ipam/topology/expand", params={
                "seed_ip": "10.0.0.1", "time_range": "24h",
            }, cookies={"session_token": "test-token"})
        finally:
            app_main.expand_topology_neighbors = original_expansion

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["complete"])
        self.assertEqual(response.json()["time_range"], "24h")

    def test_expansion_accepts_mixed_timezone_custom_window(self):
        original_expansion = app_main.expand_topology_neighbors

        async def expansion(*_args, **_kwargs):
            return {"seed": "10.0.0.1", "nodes": [], "links": [],
                    "complete": True, "truncated": False, "sources": [], "warning": None}

        app_main.expand_topology_neighbors = expansion
        try:
            response = self.client.get("/api/ipam/topology/expand", params={
                "seed_ip": "10.0.0.1",
                "start": "2026-09-01T00:00:00",
                "end": "2026-09-01T01:00:00Z",
            }, cookies={"session_token": "test-token"})
        finally:
            app_main.expand_topology_neighbors = original_expansion

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["time_range"], "custom")

    def test_expansion_can_disable_time_filter(self):
        original_expansion = app_main.expand_topology_neighbors
        captured = {}

        async def expansion(*_args, **kwargs):
            captured.update(kwargs)
            return {"seed": "10.0.0.1", "nodes": [], "links": [],
                    "complete": True, "truncated": False, "sources": [], "warning": None}

        app_main.expand_topology_neighbors = expansion
        try:
            response = self.client.get("/api/ipam/topology/expand", params={
                "seed_ip": "10.0.0.1", "time_range": "7d", "time_filter": "false",
            }, cookies={"session_token": "test-token"})
        finally:
            app_main.expand_topology_neighbors = original_expansion

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["time_range"], "all")
        self.assertEqual(captured["time_range"], "")
        self.assertIsNone(captured["start"])
        self.assertIsNone(captured["end"])

    def test_scan_fallback_serializes_valid_l4_and_l7_endpoints_and_provenance(self):
        self.entries = [
            {"id": 1, "network": "10.0.0.1", "system_name": "switch", "discovered_open_ports": [{"port": 443, "service": "https"}], "last_active_scan_at": "2026-08-18T01:00:00Z"},
        ]

        for layer in ("l4", "l7"):
            with self.subTest(layer=layer):
                response = self.client.get("/api/ipam/topology/layers", params={"layer": layer}, cookies={"session_token": "test-token"})

                self.assertEqual(response.status_code, 200)
                payload = response.json()
                self.assertEqual(payload["meta"]["evidence_status"], "scan_derived_exposure")
                self.assertEqual(len(payload["links"]), 1)
                link = payload["links"][0]
                self.assertEqual(link["source"], "entry:1")
                self.assertTrue(link["target"].startswith("scan-service:"))
                self.assertEqual(link["source_evidence"], "active_scan")
                self.assertEqual(link["provenance"], "inferred_service_exposure")

    def test_l1_endpoint_serializes_unresolved_candidate_shape(self):
        app_main.db.get_recent_topology_neighbor_candidates = lambda: [{
            "id": 12, "host": "0.0.0.0", "name": "SN3000-K30-1", "device_type": "Switch",
            "confidence": 0.7, "source": "topology_neighbor", "status": "new",
            "evidence": {"protocol": "lldp", "local_entry_id": 1, "local_port": "Gi1/0/24", "remote_port": "vmnic0"},
            "first_seen": None, "last_seen": None,
        }]

        response = self.client.get("/api/ipam/topology/layers", params={"layer": "l1"}, cookies={"session_token": "test-token"})

        self.assertEqual(response.status_code, 200)
        payload = response.json()
        candidate = next(node for node in payload["nodes"] if node["id"] == "candidate:12")
        link = next(link for link in payload["links"] if link["target"] == "candidate:12")
        self.assertEqual(candidate["kind"], "unresolved_neighbor")
        self.assertEqual(link["ipam_entry_ids"], [1])
        self.assertTrue(link["dashed"])


if __name__ == "__main__":
    unittest.main()