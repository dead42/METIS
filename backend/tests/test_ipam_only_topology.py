import pathlib
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import ipam_discovery_service
from ipam_discovery_service import (
    _apply_topology_node_limit,
    _build_ipam_only_topology,
    _query_single_source,
    expand_topology_neighbors,
    run_topology_scan,
)
from ipam_topology_observation import attach_inventory_observations


class IpamOnlyTopologyTests(unittest.IsolatedAsyncioTestCase):
    def make_expansion_source(self):
        class Response:
            status_code = 200

            def raise_for_status(self):
                return None

            def json(self):
                return {"aggregations": {"peers": {"buckets": []}}}

        class FakeClient:
            async def post(self, url, json, timeout):
                return Response()

        class FakeSource:
            name = "fake-es"

            def _get_client(self):
                return FakeClient()

            async def discover_schema(self):
                return [{"name": "connections-1", "data_type": "network_connections",
                         "schema_type": "index", "docs_count": 20}]

            async def get_field_mappings(self, _index):
                return {
                    "@timestamp": {"type": "date", "searchable": True, "aggregatable": True},
                    "source.ip": {"type": "ip", "searchable": True, "aggregatable": True},
                    "destination.ip": {"type": "ip", "searchable": True, "aggregatable": True},
                    "client.bytes": {"type": "long", "searchable": True, "aggregatable": True},
                    "server.bytes": {"type": "long", "searchable": True, "aggregatable": True},
                    "destination.port": {"type": "integer", "searchable": True, "aggregatable": True},
                    "network.transport": {"type": "keyword", "searchable": True, "aggregatable": True},
                }

        return FakeSource()

    async def test_real_graph_builders_bind_current_inventory_version(self):
        entry = {"id": 7, "network": "10.0.0.1", "network_location": "A",
                 "topology_inventory_version": "100", "last_observed_at": "2026-01-01T00:00:00Z"}
        database = SimpleNamespace(
            get_all_ipam_entries_basic=lambda **kwargs: [entry],
            get_ipam_discovery_by_ip=lambda _ip: {"enrichment": {
                "dhcp": {"hostname": "saved"}, "dns": {"hostnames": ["saved.example.test"]}}},
        )
        graphs = [await _build_ipam_only_topology(database),
                  await expand_topology_neighbors(
                      SimpleNamespace(get_es_sources=lambda: [self.make_expansion_source()]),
                      database, "10.0.0.1")]
        for graph in graphs:
            with self.subTest(graph=graph):
                self.assertEqual(graph["nodes"][0]["_inventoryVersion"], "100")
                attach_inventory_observations(graph, [entry])
                self.assertEqual(graph["nodes"][0]["inventoryObservation"]["entryId"], 7)
                self.assertNotIn("_inventoryVersion", graph["nodes"][0])

    async def test_saved_dns_dhcp_identity_is_reused_without_live_queries(self):
        source = self.make_expansion_source()
        saved = {"dhcp": {"hostname": "workstation-1", "mac_address": "00:11:22:33:44:55"},
                 "dns": {"hostnames": ["workstation.example.test"]}}
        database = SimpleNamespace(
            get_all_ipam_entries_basic=lambda **kwargs: [],
            get_ipam_discovery_by_ip=lambda _ip: {"enrichment": saved},
        )

        with patch.object(ipam_discovery_service, "DHCPEnricher") as dhcp_cls, \
             patch.object(ipam_discovery_service, "DNSEnricher") as dns_cls:
            result = await expand_topology_neighbors(
                SimpleNamespace(get_es_sources=lambda: [source]), database, "10.0.0.1",
            )

        dhcp_cls.assert_not_called()
        dns_cls.assert_not_called()
        seed = next(node for node in result["nodes"] if node["id"] == "10.0.0.1")
        self.assertEqual(seed["label"], "workstation-1")
        self.assertEqual(seed["macAddress"], "00:11:22:33:44:55")
        self.assertEqual(seed["dnsHostnames"], ["workstation.example.test"])
        self.assertIn("saved DHCP enrichment", seed["identitySources"])
        self.assertIn("saved DNS enrichment", seed["identitySources"])
        self.assertEqual(result["links"], [])

    async def test_live_identity_enrichment_fills_seed_without_creating_edges(self):
        source = self.make_expansion_source()
        database = SimpleNamespace(
            get_all_ipam_entries_basic=lambda **kwargs: [],
            get_ipam_discovery_by_ip=lambda _ip: None,
        )

        class FakeEnricher:
            def __init__(self, name, result):
                self.name = name
                self.result = result

            async def enrich(self, ip_address, es_source, time_range="7d"):
                self.assertions = (ip_address, es_source, time_range)
                return self.result

        class FakeDHCPEnricher(FakeEnricher):
            def __init__(self):
                super().__init__("dhcp", {"hostname": "lease-host", "mac_address": "AA:BB:CC:DD:EE:FF"})

        class FakeDNSEnricher(FakeEnricher):
            def __init__(self):
                super().__init__("dns", {"hostnames": ["lease-host.example.test"]})

        with patch.object(ipam_discovery_service, "DHCPEnricher", FakeDHCPEnricher), \
             patch.object(ipam_discovery_service, "DNSEnricher", FakeDNSEnricher):
            result = await expand_topology_neighbors(
                SimpleNamespace(get_es_sources=lambda: [source]), database, "10.0.0.1",
                time_range="24h",
            )

        seed = next(node for node in result["nodes"] if node["id"] == "10.0.0.1")
        self.assertEqual(seed["label"], "lease-host")
        self.assertEqual(seed["macAddress"], "AA:BB:CC:DD:EE:FF")
        self.assertEqual(seed["dnsHostnames"], ["lease-host.example.test"])
        self.assertIn("live dhcp (fake-es)", seed["identitySources"])
        self.assertIn("live dns (fake-es)", seed["identitySources"])
        self.assertEqual({item["status"] for item in result["identity_enrichment"]["sources"]}, {"supported"})
        self.assertEqual(result["links"], [])

    async def test_neighbor_expansion_is_bounded_and_marks_observed_private_peers(self):
        class Response:
            status_code = 200

            def raise_for_status(self):
                return None

            def json(self):
                return {"aggregations": {"peers": {"sum_other_doc_count": 1, "buckets": [
                    {"key": "10.0.0.2", "doc_count": 4, "bytes": {"value": 120},
                     "reported_bytes": {"value": 120},
                     "first_seen": {"value_as_string": "2026-10-25T10:00:00Z"},
                     "last_seen": {"value_as_string": "2026-10-25T11:00:00Z"},
                     "ports": {"buckets": [{"key": 443}]},
                     "protocols": {"buckets": [{"key": "tcp"}]}},
                    {"key": "8.8.8.8", "doc_count": 9, "bytes": {"value": 900},
                     "ports": {"buckets": []}, "protocols": {"buckets": []}},
                ]}}}

        class FakeClient:
            def __init__(self):
                self.calls = []

            async def post(self, url, json, timeout):
                self.calls.append(json)
                return Response()

        class FakeSource:
            name = "fake-es"

            def __init__(self):
                self.client = FakeClient()
                self.checked_indices = []

            def _get_client(self):
                return self.client

            async def discover_schema(self):
                return [{"name": "connections-1", "data_type": "network_connections",
                         "schema_type": "index", "docs_count": 20}]

            async def get_field_mappings(self, index):
                self.checked_indices.append(index)
                return {
                    "@timestamp": {"type": "date", "searchable": True, "aggregatable": True},
                    "source.ip": {"type": "ip", "searchable": True, "aggregatable": True},
                    "destination.ip": {"type": "ip", "searchable": True, "aggregatable": True},
                    "client.bytes": {"type": "long", "searchable": True, "aggregatable": True},
                    "server.bytes": {"type": "long", "searchable": True, "aggregatable": True},
                    "destination.port": {"type": "integer", "searchable": True, "aggregatable": True},
                    "network.transport": {"type": "keyword", "searchable": True, "aggregatable": True},
                }

        class FakeManager:
            def __init__(self, source):
                self.source = source

            def get_es_sources(self):
                return [self.source]

        source = FakeSource()
        database = SimpleNamespace(
            get_all_ipam_entries_basic=lambda **kwargs: [],
            get_ipam_discovery_by_ip=lambda _ip: {
                "enrichment": {"dhcp": {"hostname": "saved", "mac_address": "00:00:00:00:00:01"},
                               "dns": {"hostnames": ["saved.example.test"]}}
            },
        )
        result = await expand_topology_neighbors(
            FakeManager(source), database, "10.0.0.1", max_neighbors=1,
        )

        self.assertEqual(len(source.client.calls), 2)
        self.assertEqual(source.checked_indices, ["connections-1"])
        self.assertTrue(all("term" in str(call["query"]) for call in source.client.calls))
        self.assertTrue(all("@timestamp" in str(call["query"]) for call in source.client.calls))
        self.assertEqual({node["id"] for node in result["nodes"]}, {"10.0.0.1", "10.0.0.2"})
        self.assertEqual(len(result["links"]), 1)
        self.assertEqual(result["sources"][0]["status"], "supported")
        self.assertIsNone(result["sources"][0]["error"])
        self.assertEqual(result["links"][0]["evidence_type"], "observed")
        self.assertEqual(result["links"][0]["source"], "10.0.0.1")
        self.assertEqual(result["links"][0]["bytes"], 120)
        self.assertEqual(result["links"][0]["first_seen"], "2026-10-25T10:00:00Z")
        self.assertEqual(result["links"][0]["last_seen"], "2026-10-25T11:00:00Z")
        self.assertEqual(result["links"][0]["linkObservation"], {
            "lastObservedAt": "2026-10-25T11:00:00+00:00",
            "provenance": "elasticsearch_event",
        })
        self.assertIn("reported protocol byte counters", result["links"][0]["bytes_basis"])
        self.assertFalse(result["complete"])
        self.assertTrue(result["truncated"])

    async def test_neighbor_expansion_queries_zeek_network_metadata_indices(self):
        class Response:
            def raise_for_status(self):
                return None

            def json(self):
                return {"aggregations": {"peers": {"buckets": [
                    {"key": "10.0.0.2", "doc_count": 3},
                ]}}}

        class FakeClient:
            def __init__(self):
                self.calls = []

            async def post(self, url, json, timeout):
                self.calls.append((url, json))
                return Response()

        class FakeSource:
            name = "zeek-es"

            def __init__(self):
                self.client = FakeClient()

            def _get_client(self):
                return self.client

            async def discover_schema(self):
                return [{"name": ".ds-logs-zeek-so-2026.10.25-000001",
                         "data_type": "network_metadata", "schema_type": "index",
                         "docs_count": 100}]

            async def get_field_mappings(self, index):
                self.checked_index = index
                return {
                    "@timestamp": {"type": "date", "searchable": True, "aggregatable": True},
                    "id.orig_h": {"type": "ip", "searchable": True, "aggregatable": True},
                    "id.resp_h": {"type": "ip", "searchable": True, "aggregatable": True},
                }

        source = FakeSource()
        database = SimpleNamespace(
            get_all_ipam_entries_basic=lambda **kwargs: [],
            get_ipam_discovery_by_ip=lambda _ip: {
                "enrichment": {"dhcp": {"hostname": "saved", "mac_address": "00:00:00:00:00:01"},
                               "dns": {"hostnames": ["saved.example.test"]}}
            },
        )

        result = await expand_topology_neighbors(
            SimpleNamespace(get_es_sources=lambda: [source]), database, "10.0.0.1",
        )

        self.assertEqual(source.checked_index, ".ds-logs-zeek-so-2026.10.25-000001")
        self.assertEqual(len(source.client.calls), 2)
        self.assertEqual({node["id"] for node in result["nodes"]}, {"10.0.0.1", "10.0.0.2"})
        self.assertEqual(len(result["links"]), 1)
        self.assertEqual(result["links"][0]["evidence_type"], "observed")
        self.assertNotIn("linkObservation", result["links"][0])

    async def test_link_freshness_requires_complete_search_and_trustworthy_event_time(self):
        source = self.make_expansion_source()
        database = SimpleNamespace(
            get_all_ipam_entries_basic=lambda **kwargs: [],
            get_ipam_discovery_by_ip=lambda _ip: {"enrichment": {
                "dhcp": {"hostname": "saved"}, "dns": {"hostnames": ["saved.example.test"]}}},
        )
        for timestamp, partial in [(None, False), ("2026-01-01T00:00:00", False),
                                   ("2999-01-01T00:00:00Z", False),
                                   ("2026-01-01T00:00:00Z", True)]:
            with self.subTest(timestamp=timestamp, partial=partial):
                bucket = {"key": "10.0.0.2", "doc_count": 1}
                if timestamp is not None:
                    bucket["last_seen"] = {"value_as_string": timestamp}
                payload = {"timed_out": partial, "aggregations": {"peers": {"buckets": [bucket]}}}
                response = SimpleNamespace(raise_for_status=lambda: None, json=lambda: payload)
                client = SimpleNamespace(post=AsyncMock(return_value=response))
                source._get_client = lambda: client
                result = await expand_topology_neighbors(
                    SimpleNamespace(get_es_sources=lambda: [source]), database, "10.0.0.1")
                if partial:
                    self.assertFalse(result["complete"])
                    self.assertEqual(result["links"], [])
                else:
                    self.assertEqual(len(result["links"]), 1)
                    self.assertNotIn("linkObservation", result["links"][0])

    async def test_neighbor_expansion_can_omit_time_filter_without_live_enrichment(self):
        class Response:
            def raise_for_status(self):
                return None

            def json(self):
                return {"aggregations": {"peers": {"buckets": []}}}

        class FakeClient:
            def __init__(self):
                self.calls = []

            async def post(self, url, json, timeout):
                self.calls.append(json)
                return Response()

        source = self.make_expansion_source()
        source.client = FakeClient()
        source._get_client = lambda: source.client
        database = SimpleNamespace(
            get_all_ipam_entries_basic=lambda **kwargs: [],
            get_ipam_discovery_by_ip=lambda _ip: None,
        )

        with patch.object(ipam_discovery_service, "DHCPEnricher") as dhcp_cls, \
             patch.object(ipam_discovery_service, "DNSEnricher") as dns_cls:
            result = await expand_topology_neighbors(
                SimpleNamespace(get_es_sources=lambda: [source]), database,
                "10.0.0.1", time_range="",
            )

        dhcp_cls.assert_not_called()
        dns_cls.assert_not_called()
        self.assertTrue(all("@timestamp" not in str(call["query"]) for call in source.client.calls))
        self.assertTrue(any(item["status"] == "skipped" for item in result["identity_enrichment"]["sources"]))

    async def test_neighbor_expansion_invalid_seed_is_rejected(self):
        with self.assertRaises(ValueError):
            await expand_topology_neighbors(SimpleNamespace(), SimpleNamespace(), "not-an-ip")

    async def test_neighbor_expansion_skips_indices_without_compatible_ip_fields(self):
        class FakeSource:
            name = "unsupported-es"

            def __init__(self):
                self.search_calls = 0

            async def discover_schema(self):
                return [{"name": "connections-unmapped", "data_type": "network_connections",
                         "schema_type": "index", "docs_count": 10}]

            async def get_field_mappings(self, _index):
                return {"@timestamp": {"type": "date", "searchable": True,
                                        "aggregatable": True}}

            def _get_client(self):
                self.search_calls += 1
                raise AssertionError("Unsupported index must not be queried")

        source = FakeSource()
        database = SimpleNamespace(
            get_all_ipam_entries_basic=lambda **kwargs: [],
            get_ipam_discovery_by_ip=lambda _ip: {
                "enrichment": {"dhcp": {"hostname": "saved", "mac_address": "00:00:00:00:00:01"},
                               "dns": {"hostnames": ["saved.example.test"]}}
            },
        )
        result = await expand_topology_neighbors(
            SimpleNamespace(get_es_sources=lambda: [source]),
            database, "10.0.0.1",
        )

        self.assertEqual(source.search_calls, 0)
        self.assertFalse(result["complete"])
        self.assertIn("no compatible ECS or Zeek connection IP fields", result["sources"][0]["error"])

    async def test_ipam_fallback_does_not_infer_device_links(self):
        class FakeDatabase:
            def get_all_ipam_entries_basic(self, global_only=False):
                assert global_only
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
                        "outbound": {"buckets": [{
                            "key": "10.0.0.1", "doc_count": 2,
                            "total_bytes": {"value": 100}, "unique_dests": {"value": 1},
                            "dest_ports": {"buckets": []},
                            "destinations": {"buckets": [{
                                "key": "10.0.0.2", "doc_count": 2,
                                "bytes_out": {"value": 100}, "ports": {"buckets": []},
                                "protocols": {"buckets": []},
                            }]},
                        }]},
                        "inbound": {"buckets": []},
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
        self.assertEqual(len(source.client.calls), 1)
        self.assertEqual(source.client.calls[0][0].split("/")[1], "connections-1")
        query = source.client.calls[0][1]
        self.assertIn("source.ip", str(query))
        self.assertIn("destination.ip", str(query))
        self.assertIn("terms", str(query))
        self.assertNotIn("id.orig_h", str(query))
        self.assertEqual(buckets[0]["key"], "10.0.0.1")
        self.assertEqual(buckets[0]["destinations"]["buckets"][0]["key"], "10.0.0.2")

    async def test_query_batches_large_inventory_into_bounded_requests(self):
        class Response:
            status_code = 200

            def raise_for_status(self):
                return None

            def json(self):
                return {"hits": {"total": {"value": 0}},
                        "aggregations": {"outbound": {"buckets": []},
                                         "inbound": {"buckets": []}}}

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
        target_ips = [f"10.0.{index // 254}.{index % 254 + 1}" for index in range(525)]
        result = await _query_single_source(
            source, ["connections-1"], "now-7d", 500, 30,
            target_ips=target_ips,
        )

        self.assertEqual(len(source.client.calls), 11)
        for _, body in source.client.calls:
            outbound_terms = body["aggs"]["outbound"]["terms"]["size"]
            self.assertLessEqual(outbound_terms, 50)
            self.assertIn("terms", str(body["query"]))
        self.assertEqual(result[4], None)
        self.assertEqual(result[5], 0)

    async def test_query_splits_batches_after_gateway_timeout(self):
        class Response:
            status_code = 200

            def raise_for_status(self):
                return None

            def json(self):
                return {"hits": {"total": {"value": 0}},
                        "aggregations": {"outbound": {"buckets": []},
                                         "inbound": {"buckets": []}}}

        class GatewayTimeoutResponse(Response):
            status_code = 504

            def raise_for_status(self):
                import httpx
                request = httpx.Request("POST", "https://example.test/_search")
                response = httpx.Response(504, request=request)
                raise httpx.HTTPStatusError("gateway timeout", request=request,
                                            response=response)

        class FakeClient:
            def __init__(self):
                self.calls = []

            async def post(self, url, json, timeout):
                self.calls.append(json)
                target_terms = next(
                    clause["bool"]["should"][0]["terms"]["source.ip"]
                    for clause in json["query"]["bool"]["filter"]
                    if "bool" in clause)
                return GatewayTimeoutResponse() if "10.1.0.1" in target_terms else Response()

        class FakeSource:
            name = "fake-es"

            def __init__(self):
                self.client = FakeClient()

            def _get_client(self):
                return self.client

        source = FakeSource()
        target_ips = [f"10.1.{index // 254}.{index % 254 + 1}" for index in range(25)]
        result = await _query_single_source(
            source, ["connections-1"], "now-7d", 500, 30,
            target_ips=target_ips,
        )

        self.assertGreater(len(source.client.calls), 1)
        self.assertIsNone(result[4])
        self.assertGreater(result[5], 0)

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
            def get_all_ipam_entries_basic(self, global_only=False):
                assert global_only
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