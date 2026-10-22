import pathlib
import sys
import unittest
from unittest.mock import AsyncMock

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from ipam_discovery_service import (
    _apply_topology_node_limit,
    _build_ipam_only_topology,
    _query_single_source,
    run_topology_scan,
)


class IpamOnlyTopologyTests(unittest.IsolatedAsyncioTestCase):
    async def test_ipam_fallback_does_not_infer_device_links(self):
        class FakeDatabase:
            def get_all_ipam_entries_basic(self):
                return [
                    {"id": 1, "network": "10.0.0.1", "device_type": "Router"},
                    {"id": 2, "network": "10.0.0.2", "device_type": "Client"},
                    {"id": 3, "network": "10.0.0.0/24", "system_name": "Office"},
                ]

        result = await _build_ipam_only_topology(FakeDatabase())

        self.assertTrue(result["ipamOnly"])
        self.assertEqual(len(result["nodes"]), 2)
        self.assertEqual(result["links"], [])
        self.assertIn("No device-to-device links were inferred", result["warning"])

    async def test_query_is_scoped_to_exact_inventory_endpoint_and_ecs_fields(self):
        class Response:
            status_code = 200

            def raise_for_status(self):
                return None

            def json(self):
                return {
                    "hits": {"total": {"value": 3}},
                    "aggregations": {
                        "outbound": {
                            "doc_count": 2,
                            "total_bytes": {"value": 100},
                            "unique_dests": {"value": 1},
                            "dest_ports": {"buckets": []},
                            "destinations": {"buckets": [{
                                "key": "10.0.0.2", "doc_count": 2,
                                "bytes_out": {"value": 100}, "ports": {"buckets": []},
                                "protocols": {"buckets": []},
                            }]},
                        },
                        "inbound": {
                            "doc_count": 1,
                            "total_bytes": {"value": 20},
                            "unique_dests": {"value": 1},
                            "dest_ports": {"buckets": []},
                            "destinations": {"buckets": []},
                        },
                    },
                }

        class FakeClient:
            def __init__(self):
                self.calls = []

            async def post(self, url, json, timeout):
                self.calls.append((url, json))
                return Response()

        class FakeSource:
            name = "fake-es"

            def __init__(self):
                self.client = FakeClient()

            def _get_client(self):
                return self.client

        source = FakeSource()
        buckets, hits, relation, _, error, failures = await _query_single_source(
            source, ["connections-1"], "now-24h", 100, 30,
            target_ips=["10.0.0.1"],
        )

        self.assertIsNone(error)
        self.assertEqual(hits, 3)
        self.assertEqual(relation, "eq")
        self.assertEqual(failures, 0)
        self.assertEqual(source.client.calls[0][0].split("/")[1], "connections-1")
        query = source.client.calls[0][1]
        self.assertIn("source.ip", str(query))
        self.assertIn("destination.ip", str(query))
        self.assertNotIn("id.orig_h", str(query))
        self.assertEqual(buckets[0]["key"], "10.0.0.1")
        self.assertEqual(buckets[0]["destinations"]["buckets"][0]["key"], "10.0.0.2")

    async def test_query_preserves_lower_bound_hit_relation(self):
        class Response:
            def raise_for_status(self):
                return None

            def json(self):
                return {"hits": {"total": {"value": 10000, "relation": "gte"}},
                        "aggregations": {}}

        class FakeClient:
            async def post(self, url, json, timeout):
                return Response()

        class FakeSource:
            name = "fake-es"

            def _get_client(self):
                return FakeClient()

        buckets, hits, relation, _, error, failures = await _query_single_source(
            FakeSource(), ["connections-1"], "now-24h", 100, 30,
            target_ips=["10.0.0.1"],
        )

        self.assertEqual(hits, 10000)
        self.assertEqual(relation, "gte")
        self.assertIsNone(error)
        self.assertEqual(failures, 0)

    def test_node_limit_prunes_links_and_prioritizes_inventory(self):
        nodes = [
            {"id": "peer", "networkStatus": "peer", "connections": 100},
            {"id": "known", "networkStatus": "known", "connections": 1},
            {"id": "other", "networkStatus": "discovered", "connections": 50},
        ]
        links = [
            {"source": "known", "target": "peer"},
            {"source": "known", "target": "other"},
        ]

        limited_nodes, limited_links, truncated = _apply_topology_node_limit(
            nodes, links, 2
        )

        self.assertTrue(truncated)
        self.assertEqual({node["id"] for node in limited_nodes}, {"known", "peer"})
        self.assertEqual(limited_links, [links[0]])

    def test_node_limit_reports_not_truncated_when_at_limit(self):
        nodes = [{"id": "known", "networkStatus": "known"}]
        result_nodes, result_links, truncated = _apply_topology_node_limit(
            nodes, [], 1
        )

        self.assertFalse(truncated)
        self.assertEqual(result_nodes, nodes)
        self.assertEqual(result_links, [])

    async def test_scan_excludes_metadata_and_does_not_guess_fallback_index(self):
        class FakeDatabase:
            def get_all_ipam_entries_basic(self):
                return [{"id": 1, "network": "10.0.0.1"}]

        class FakeSource:
            name = "fake-es"
            query_config = {}

            async def discover_schema(self):
                return [
                    {"name": "zeek-dns", "data_type": "network_metadata",
                     "docs_count": 50, "schema_type": "index"},
                    {"name": "connection-guess", "data_type": "network_connections",
                     "docs_count": 1, "schema_type": "pattern"},
                ]

        class FakeManager:
            def get_es_sources(self):
                return [FakeSource()]

        result = await run_topology_scan(FakeManager(), FakeDatabase())

        self.assertTrue(result["ipamOnly"])
        self.assertEqual(result["links"], [])
        self.assertEqual(result["sources_queried"][0]["index_count"], 0)
        self.assertIn("No discovered network connection indices",
                      result["sources_queried"][0]["error"])


if __name__ == "__main__":
    unittest.main()