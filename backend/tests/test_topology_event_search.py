import pathlib
import sys
import unittest
from unittest.mock import AsyncMock

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from ipam_discovery_service import (
    search_topology_events,
    search_topology_file_activity,
)


class FakeResponse:
    def __init__(self, payload=None, status_code=200):
        self.payload = payload or {"hits": {"hits": []}}
        self.status_code = status_code

    def json(self):
        return self.payload


class FakeClient:
    def __init__(self, response=None):
        self.response = response or FakeResponse()
        self.calls = []

    async def post(self, url, json, timeout):
        self.calls.append((url, json))
        return self.response


class FakeSource:
    name = "test-es"

    def __init__(self, indices, fields, response=None):
        self.indices = indices
        self.fields = fields
        self.client = FakeClient(response)
        self.discover_schema = AsyncMock(return_value=indices)
        self.get_field_mappings = AsyncMock(return_value=fields)

    def _get_client(self):
        return self.client


class FakeManager:
    def __init__(self, *sources):
        self.sources = list(sources)

    def get_es_sources(self):
        return self.sources


class TopologyEventSearchTests(unittest.IsolatedAsyncioTestCase):
    async def test_invalid_ip_and_port_are_rejected(self):
        manager = FakeManager()
        invalid_ip = await search_topology_events(manager, "not-an-ip", "10.0.0.2")
        invalid_port = await search_topology_events(manager, "10.0.0.1", "10.0.0.2", port=65536)
        self.assertEqual(invalid_ip["error"], "Invalid IP address")
        self.assertIn("Port", invalid_port["error"])

    async def test_event_search_is_bounded_and_preserves_provenance(self):
        fields = {name: {"type": "keyword", "searchable": True} for name in (
            "source.ip", "destination.ip", "source.port", "destination.port", "@timestamp",
            "network.transport", "network.bytes",
        )}
        response = FakeResponse({"hits": {"hits": [{
            "_index": "netflow-2026.01", "_id": "evt-1",
            "_source": {
                "@timestamp": "2026-01-01T00:00:00Z",
                "source": {"ip": "10.0.0.1", "port": 50123},
                "destination": {"ip": "10.0.0.2", "port": 443},
                "network": {"transport": "tcp", "bytes": 512},
            },
        }]}})
        source = FakeSource([{"name": "netflow-2026.01", "docs_count": 5,
                              "data_type": "network_connections"}], fields, response)
        result = await search_topology_events(
            FakeManager(source), "10.0.0.1", "10.0.0.2", port=443, limit=1000)

        self.assertTrue(result["supported"])
        self.assertEqual(result["limit"], 100)
        self.assertEqual(result["events"][0]["source_ip"], "10.0.0.1")
        self.assertEqual(result["events"][0]["destination_port"], 443)
        self.assertEqual(result["events"][0]["bytes"], 512)
        self.assertEqual(result["events"][0]["index"], "netflow-2026.01")
        self.assertEqual(result["events"][0]["event_id"], "evt-1")
        _, body = source.client.calls[0]
        self.assertEqual(body["size"], 100)
        self.assertEqual(body["query"]["bool"]["filter"][-1]["bool"]["should"][0]["term"]["source.port"], 443)

    async def test_empty_valid_schema_is_supported_but_missing_schema_is_not(self):
        fields = {name: {"type": "keyword", "searchable": True} for name in (
            "source.ip", "destination.ip", "source.port", "destination.port", "@timestamp",
        )}
        valid = FakeSource([{"name": "conn", "docs_count": 1,
                             "data_type": "network_connections"}], fields)
        unsupported = FakeSource([{"name": "conn", "docs_count": 1,
                                   "data_type": "network_connections"}], {"message": {"type": "text"}})

        supported_result = await search_topology_events(FakeManager(valid), "10.0.0.1", "10.0.0.2")
        unsupported_result = await search_topology_events(FakeManager(unsupported), "10.0.0.1", "10.0.0.2")
        self.assertTrue(supported_result["supported"])
        self.assertEqual(supported_result["events"], [])
        self.assertFalse(unsupported_result["supported"])
        self.assertEqual(unsupported_result["sources"][0]["status"], "unsupported")

    async def test_file_activity_returns_nested_metadata_only(self):
        fields = {name: {"type": "keyword", "searchable": True} for name in (
            "source.ip", "destination.ip", "@timestamp", "file.name", "file.mime_type",
            "file.size", "md5", "event.action",
        )}
        response = FakeResponse({"hits": {"hits": [{
            "_index": "zeek-files", "_id": "file-1",
            "_source": {
                "@timestamp": "2026-01-01T00:00:00Z",
                "source": {"ip": "10.0.0.1"}, "destination": {"ip": "10.0.0.2"},
                "file": {"name": "sample.bin", "mime_type": "application/octet-stream", "size": 42},
                "md5": "abcd", "event": {"action": "seen"},
            },
        }]}})
        source = FakeSource([{"name": "zeek-files", "docs_count": 2,
                              "data_type": "file_activity"}], fields, response)
        result = await search_topology_file_activity(FakeManager(source), "10.0.0.1")

        self.assertTrue(result["supported"])
        self.assertTrue(result["metadata_only"])
        self.assertEqual(result["events"][0]["filename"], "sample.bin")
        self.assertEqual(result["events"][0]["mime_type"], "application/octet-stream")
        self.assertEqual(result["events"][0]["size"], 42)
        self.assertEqual(result["events"][0]["hashes"]["md5"], "abcd")
        self.assertNotIn("content", result["events"][0])

    async def test_no_configured_sources_reports_unsupported(self):
        result = await search_topology_file_activity(FakeManager(), "10.0.0.1")
        self.assertFalse(result["supported"])
        self.assertIn("No Elasticsearch", result["message"])

    async def test_search_error_does_not_claim_support(self):
        fields = {name: {"type": "keyword", "searchable": True} for name in (
            "source.ip", "destination.ip", "source.port", "destination.port", "@timestamp",
        )}
        source = FakeSource([{"name": "conn", "docs_count": 1,
                              "data_type": "network_connections"}], fields,
                           FakeResponse(status_code=503))
        result = await search_topology_events(FakeManager(source), "10.0.0.1", "10.0.0.2")
        self.assertFalse(result["supported"])
        self.assertEqual(result["sources"][0]["status"], "error")
        self.assertEqual(result["sources"][0]["error"], "Search returned HTTP 503")


if __name__ == "__main__":
    unittest.main()
