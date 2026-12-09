"""Security Onion lookups: query shape, result mapping, and failures an analyst can act on."""

import asyncio
import pathlib
import sys
import unittest
from types import SimpleNamespace
from unittest import mock

import httpx
from fastapi.testclient import TestClient

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import main as app_main
import security_onion_service as so


class FakeSource:
    """Stands in for an Elasticsearch data source; records each search it is asked to run."""

    source_id, name = 4, "SecurityOnion"

    def __init__(self, responses=None, status_code=200, error=None, capabilities=("security_onion",)):
        self.responses = list(responses or [{}])
        self.status_code, self.error = status_code, error
        self.capabilities = list(capabilities)
        self.calls = []

    def has_capability(self, capability):
        return capability in self.capabilities

    def _get_client(self):
        return self

    async def post(self, url, params=None, json=None):
        self.calls.append((url, json))
        if self.error:
            raise self.error
        body = self.responses.pop(0) if len(self.responses) > 1 else self.responses[0]
        return httpx.Response(self.status_code, json=body, request=httpx.Request("POST", "https://so.test/" + url))


ALERT_HIT = {"_id": "a1", "_source": {
    "@timestamp": "2026-12-07T21:00:00Z",
    "rule": {"name": "ET SCAN Example", "uuid": "2001219", "category": "Attempted Recon", "action": "allowed"},
    "event": {"severity_label": "medium"},
    "source": {"ip": "192.0.2.10"}, "destination": {"ip": "198.51.100.7"},
    "network": {"transport": "tcp"}, "observer": {"name": "so-sensor"},
}}


class IndicatorTests(unittest.TestCase):
    def test_only_ips_and_domains_are_kept_deduplicated_and_lowercased(self):
        cleaned = so.clean_indicators(["192.0.2.10", " 192.0.2.10 ", "Evil.Example.COM", "2001:db8::1", "not an indicator", "e3b0c442"])

        self.assertEqual(cleaned, {"ip": ["192.0.2.10", "2001:db8::1"], "domain": ["evil.example.com"]})

    def test_indicator_list_is_capped(self):
        cleaned = so.clean_indicators([f"192.0.2.{n}" for n in range(60)])

        self.assertEqual(len(cleaned["ip"]), so.MAX_INDICATORS)


class QueryTests(unittest.TestCase):
    def test_connections_include_source_and_observed_direction(self):
        source = FakeSource([{
            "hits": {"total": {"value": 1}, "hits": [{"_source": {
                "@timestamp": "2026-12-09T15:00:00Z",
                "source": {"ip": "192.0.2.10", "port": 1234},
                "destination": {"ip": "198.51.100.7", "port": 443},
                "network": {"transport": "tcp", "community_id": "1:test"},
            }}]},
        }])
        result = asyncio.run(so.connections(source, "192.0.2.10", "198.51.100.7", "24h"))
        self.assertEqual(result["source_name"], "SecurityOnion")
        self.assertEqual(result["time_range"], "24h")
        self.assertEqual(result["connections"][0]["source_ip"], "192.0.2.10")
        self.assertEqual(result["connections"][0]["destination_ip"], "198.51.100.7")

    def test_alerts_filter_on_either_address_and_map_the_alert_fields(self):
        source = FakeSource([{
            "hits": {"total": {"value": 1}, "hits": [ALERT_HIT]},
            "aggregations": {"rules": {"buckets": [{"key": "ET SCAN Example", "doc_count": 1}]}, "severity": {"buckets": []}},
        }])

        result = asyncio.run(so.alerts(source, ips=["192.0.2.10"], time_range="24h"))

        index, body = source.calls[0]
        filters = body["query"]["bool"]["filter"]
        self.assertTrue(index.startswith("logs-suricata.alerts-so"))
        self.assertEqual(filters[0]["range"]["@timestamp"], {
            "gte": result["provenance"]["window"]["start"], "lt": result["provenance"]["window"]["end"],
        })
        self.assertEqual(filters[-1]["bool"]["should"], [
            {"terms": {"source.ip": ["192.0.2.10"]}}, {"terms": {"destination.ip": ["192.0.2.10"]}},
        ])
        self.assertEqual(result["total"], 1)
        self.assertEqual(result["top_rules"], [{"key": "ET SCAN Example", "count": 1}])
        self.assertEqual(result["alerts"][0], {
            "id": "a1", "timestamp": "2026-12-07T21:00:00Z", "rule_name": "ET SCAN Example", "rule_id": "2001219",
            "category": "Attempted Recon", "severity": "medium", "action": "allowed", "source_ip": "192.0.2.10",
            "destination_ip": "198.51.100.7", "transport": "tcp", "sensor": "so-sensor",
        })

    def test_case_summary_counts_zeek_events_per_address_and_dns_queries_per_domain(self):
        source = FakeSource([
            {"hits": {"total": {"value": 0}, "hits": []}},
            {"aggregations": {"per_ip": {"buckets": {"192.0.2.10": {"doc_count": 12}}}}},
            {"aggregations": {"names": {"buckets": [{"key": "evil.example.com", "doc_count": 3}]}}},
        ])

        summary = asyncio.run(so.case_summary(
            source, {"ip": ["192.0.2.10", "192.0.2.11"], "domain": ["evil.example.com", "quiet.example.com"]}))

        self.assertEqual(summary["hosts"], [{"ip": "192.0.2.10", "zeek_events": 12}, {"ip": "192.0.2.11", "zeek_events": 0}])
        self.assertEqual(summary["domains"], [
            {"domain": "evil.example.com", "dns_queries": 3}, {"domain": "quiet.example.com", "dns_queries": 0},
        ])
        window = summary["provenance"]["window"]
        for _, body in source.calls:
            self.assertEqual(body["query"]["bool"]["filter"][0]["range"]["@timestamp"], {
                "gte": window["start"], "lt": window["end"],
            })

    def test_collection_reports_omitted_indicators_and_limited_alerts(self):
        indicators = so.clean_indicators([f"192.0.2.{n}" for n in range(30)])
        source = FakeSource([
            {"hits": {"total": {"value": 2}, "hits": [ALERT_HIT]}, "aggregations": {
                "rules": {"sum_other_doc_count": 1, "buckets": []}}},
            {"aggregations": {"per_ip": {"buckets": {}}}},
        ])
        result = asyncio.run(so.case_summary(source, indicators))
        self.assertEqual(result["indicators_omitted"], {"ip": 5, "domain": 0})
        self.assertTrue(result["alerts"]["records_truncated"])
        self.assertEqual(result["alerts"]["returned_count"], 1)
        self.assertTrue(result["alerts"]["provenance"]["aggregations_truncated_or_approximate"])
        self.assertTrue(result["provenance"]["collection_run_id"])

    def test_partial_or_inexact_search_is_not_a_no_match(self):
        for response in ({"timed_out": True}, {"_shards": {"failed": 1}},
                         {"hits": {"total": {"value": 10000, "relation": "gte"}}}):
            with self.subTest(response=response), self.assertRaises(so.SecurityOnionUnavailable):
                asyncio.run(so.alerts(FakeSource([response])))

    def test_unsupported_time_range_and_bad_address_are_rejected_before_any_query(self):
        source = FakeSource()
        with self.assertRaises(ValueError):
            asyncio.run(so.alerts(source, time_range="90y"))
        with self.assertRaises(ValueError):
            asyncio.run(so.host_activity(source, "10.0.0.1 OR *"))
        with self.assertRaises(ValueError):
            asyncio.run(so.connections(source, "192.0.2.10", "evil.example.com"))
        self.assertEqual(source.calls, [])

    def test_failures_become_messages_without_internal_detail(self):
        cases = (
            (FakeSource(status_code=403), "not allowed to read"),
            (FakeSource(status_code=500), "HTTP 500"),
            (FakeSource(error=httpx.ReadTimeout("slow")), "did not answer in time"),
            (FakeSource(error=httpx.ConnectError("refused 10.0.0.5:9200")), "could not be reached"),
        )
        for source, expected in cases:
            with self.subTest(expected=expected):
                with self.assertRaises(so.SecurityOnionUnavailable) as ctx:
                    asyncio.run(so.alerts(source))
                self.assertIn(expected, str(ctx.exception))
                self.assertNotIn("10.0.0.5", str(ctx.exception))


class SourceSelectionTests(unittest.TestCase):
    def test_only_a_source_marked_security_onion_is_used(self):
        plain = FakeSource(capabilities=("search", "ai_tools"))
        grid = FakeSource(capabilities=("security_onion",))
        manager = SimpleNamespace(get_es_sources=lambda: [plain, grid])

        self.assertIs(so.find_source(manager), grid)
        self.assertIsNone(so.find_source(manager, require="ai_tools"))
        self.assertIsNone(so.find_source(SimpleNamespace(get_es_sources=lambda: [plain])))

    def test_explicit_selection_requires_a_matching_enabled_security_onion_source(self):
        first, second = FakeSource(), FakeSource()
        second.source_id, second.name = 9, "Second grid"
        other = FakeSource(capabilities=("search",))
        other.source_id = 11
        manager = SimpleNamespace(get_es_sources=lambda: [first, second, other])
        self.assertIs(so.select_source(manager, 9), second)
        self.assertIsNone(so.select_source(manager, 11))
        self.assertIsNone(so.select_source(manager, 999))
        self.assertIs(so.select_source(manager), first)
        self.assertIs(so.select_source(SimpleNamespace(get_es_sources=lambda: [first])), first)


class EndpointTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(app_main.app)

    def setUp(self):
        patcher = mock.patch.object(app_main.Session, "get_session", staticmethod(
            lambda token: SimpleNamespace(
                analyst_id=1, analyst_name="Analyst", email="analyst@example.com",
                is_admin=False, must_change_password=False,
            ) if token == "t" else None
        ))
        patcher.start()
        self.addCleanup(patcher.stop)

    def _get(self, path, source, **params):
        manager = SimpleNamespace(get_es_sources=lambda: [source] if source else [])
        with mock.patch.object(app_main, "ds_manager", manager):
            return self.client.get(path, params=params, cookies={"session_token": "t"})

    def test_status_reports_not_configured_without_a_source(self):
        self.assertEqual(self._get("/api/security-onion/status", None).json(), {"configured": False})

    def test_lookup_without_a_source_is_not_found_and_requires_sign_in(self):
        self.assertEqual(self._get("/api/security-onion/host", None, ip="192.0.2.10").status_code, 404)
        self.assertEqual(self.client.get("/api/security-onion/host", params={"ip": "192.0.2.10"}).status_code, 401)

    def test_bad_input_is_400_and_an_unreachable_grid_is_503_with_its_message(self):
        self.assertEqual(self._get("/api/security-onion/host", FakeSource(), ip="not-an-ip").status_code, 400)

        down = self._get("/api/security-onion/host", FakeSource(error=httpx.ConnectError("x")), ip="192.0.2.10")
        self.assertEqual(down.status_code, 503)
        self.assertEqual(down.json()["detail"], "Security Onion could not be reached.")

    def test_case_lookup_uses_iocs_and_addresses_in_affected_systems(self):
        investigation = {
            "id": 7, "iocs": '{"ip_addresses": ["192.0.2.10"], "domains": ["evil.example.com"]}',
            "affected_systems": "ws-01 (192.0.2.44)",
        }
        captured = {}

        async def fake_summary(source, indicators, time_range):
            captured.update(indicators=indicators, time_range=time_range)
            return {"source_name": "SecurityOnion", "indicators": indicators}

        with mock.patch.object(app_main.db, "get_investigation", return_value=investigation), \
             mock.patch.object(app_main.security_onion_service, "case_summary", fake_summary):
            response = self._get("/api/investigations/7/security-onion", FakeSource(), time_range="24h")

        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(captured, {
            "indicators": {"ip": ["192.0.2.10", "192.0.2.44"], "domain": ["evil.example.com"]}, "time_range": "24h",
        })

    def test_multiple_sources_route_selected_queries_and_preserve_legacy_default(self):
        first, second = FakeSource(), FakeSource()
        second.source_id, second.name = 9, "Second grid"
        other = FakeSource(capabilities=("search",))
        other.source_id = 11
        manager = SimpleNamespace(get_es_sources=lambda: [first, second, other])
        investigation = {"id": 7, "iocs": '{"ip_addresses":["192.0.2.10"]}', "affected_systems": ""}
        with mock.patch.object(app_main, "ds_manager", manager), \
             mock.patch.object(app_main.db, "get_investigation", return_value=investigation):
            def get(path, **params):
                return self.client.get(path, params=params, cookies={"session_token": "t"})
            listed = get("/api/security-onion/sources")
            self.assertEqual(listed.json()["sources"], [
                {"source_id": 4, "source_name": "SecurityOnion"},
                {"source_id": 9, "source_name": "Second grid"},
            ])
            self.assertEqual(get("/api/security-onion/status").json()["source_id"], 4)
            self.assertEqual(get("/api/investigations/7/security-onion").json()["provenance"]["source_id"], 4)
            self.assertEqual(get("/api/security-onion/status", source_id=11).status_code, 404)
            self.assertEqual(get("/api/investigations/7/security-onion", source_id=999).status_code, 404)
            first.calls.clear()
            status = get("/api/security-onion/status", source_id=9)
            self.assertEqual(status.status_code, 200)
            self.assertEqual(status.json()["source_id"], 9)
            case = get("/api/investigations/7/security-onion", source_id=9)
            self.assertEqual(case.status_code, 200)
            self.assertEqual(case.json()["provenance"]["source_id"], 9)
            for path, params in (
                ("/api/security-onion/alerts", {"ip": "192.0.2.10"}),
                ("/api/security-onion/host", {"ip": "192.0.2.10"}),
                ("/api/security-onion/domain", {"name": "example.com"}),
                ("/api/security-onion/connections", {"ip_a": "192.0.2.10", "ip_b": "192.0.2.11"}),
            ):
                self.assertEqual(get(path, source_id=9, **params).status_code, 200, path)
            self.assertEqual(first.calls, [])
            self.assertTrue(second.calls)
            self.assertEqual(other.calls, [])
            self.assertEqual(get("/api/security-onion/host", ip="192.0.2.10").status_code, 200)
            self.assertTrue(first.calls)

    def test_selected_grid_failure_does_not_fall_back_to_another_grid(self):
        first = FakeSource()
        second = FakeSource(error=httpx.ConnectError("unreachable"))
        second.source_id = 9
        manager = SimpleNamespace(get_es_sources=lambda: [first, second])
        with mock.patch.object(app_main, "ds_manager", manager):
            response = self.client.get("/api/security-onion/host", params={"source_id": 9, "ip": "192.0.2.10"}, cookies={"session_token": "t"})
        self.assertEqual(response.status_code, 503)
        self.assertEqual(first.calls, [])

    def test_no_indicators_still_checks_source_selection(self):
        first, second = FakeSource(), FakeSource()
        second.source_id, second.name = 9, "Second grid"
        manager = SimpleNamespace(get_es_sources=lambda: [first, second])
        with mock.patch.object(app_main, "ds_manager", manager), \
             mock.patch.object(app_main.db, "get_investigation", return_value={"id": 7, "iocs": "{}", "affected_systems": ""}):
            def get(**params):
                return self.client.get("/api/investigations/7/security-onion", params=params, cookies={"session_token": "t"})
            self.assertEqual(get().json()["source_id"], 4)
            self.assertEqual(get(source_id=999).status_code, 404)
            self.assertEqual(get(source_id=9).json()["source_id"], 9)
            self.assertEqual(first.calls + second.calls, [])


if __name__ == "__main__":
    unittest.main()
