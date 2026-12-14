import copy
import ipaddress
import os
import pathlib
import sys
import unittest
import uuid
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
from urllib.parse import urlparse

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import httpx
import psycopg2
from psycopg2 import sql
from data_sources_service import ElasticsearchDataSource
from database import DatabaseHandler
import ipam_discovery_service as discovery


class Response:
    def __init__(self, data):
        self.data = data

    def raise_for_status(self):
        pass

    def json(self):
        return self.data


class Source:
    def __init__(self, source_id=1, ok=True, client=None, indices=None):
        self.source_id = source_id
        self.name = f"source-{source_id}"
        self.ok = ok
        self.client = client
        self.indices = indices or []

    async def test_connection(self):
        return {"ok": self.ok, "error": None if self.ok else "unreachable"}

    async def discover_schema(self):
        return self.indices

    def _get_client(self):
        return self.client


@unittest.skipUnless(os.getenv("METIS_DISPOSABLE_ES_URL"), "requires disposable Elasticsearch")
class ScopedElasticsearchTests(unittest.IsolatedAsyncioTestCase):
    async def test_multivalued_fields_never_return_out_of_scope_buckets(self):
        url = os.environ["METIS_DISPOSABLE_ES_URL"]
        parsed = urlparse(url)
        if parsed.scheme != "http" or parsed.hostname != "127.0.0.1":
            self.fail("METIS_DISPOSABLE_ES_URL must point to an explicitly disposable loopback instance")
        index = "metis-scope-test-" + uuid.uuid4().hex
        responses = []

        async def capture(response):
            if response.request.url.path.endswith("/_search"):
                await response.aread()
                response.raise_for_status()
                responses.append(response.json())

        async with httpx.AsyncClient(base_url=url, event_hooks={"response": [capture]}) as client:
            response = await client.put(f"/{index}", json={
                "mappings": {"properties": {"source": {"properties": {"ip": {"type": "ip"}}}}}
            })
            response.raise_for_status()
            try:
                docs = [
                    ["10.1.2.3"], ["198.51.100.4"], ["10.2.3.4", "198.51.100.4"],
                    ["2001:db8::1"], ["2001:db9::1"], ["2001:db8::2", "198.51.100.4"],
                ]
                for number, addresses in enumerate(docs):
                    response = await client.put(f"/{index}/_doc/{number}?refresh=true",
                                                json={"source": {"ip": addresses}})
                    response.raise_for_status()
                source = Source(client=client, indices=[
                    {"name": index, "data_type": "network_connections", "docs_count": len(docs)}
                ])
                cases = [
                    (["10.0.0.0/8"], {"10.1.2.3"}),
                    (["2001:db8::/32"], {"2001:db8::1"}),
                    (["::/0"], {"2001:db8::1", "2001:db9::1"}),
                    (["0.0.0.0/0"], {"10.1.2.3", "10.2.3.4", "198.51.100.4"}),
                    (["10.0.0.0/8", "2001:db8::/32"], {"10.1.2.3", "2001:db8::1"}),
                ]
                for cidrs, expected in cases:
                    responses.clear()
                    result = await discovery.NetworkConnectionsAgent().discover(
                        source, time_range="none", allowed_networks=cidrs)
                    self.assertFalse(result.errors)
                    self.assertFalse(result.scope_errors)
                    self.assertEqual({row["ip_address"] for row in result}, expected)
                    networks = [ipaddress.ip_network(cidr) for cidr in cidrs]
                    self.assertTrue(responses)
                    for response in responses:
                        for bucket in response["aggregations"]["unique_ips"]["buckets"]:
                            address = ipaddress.ip_address(bucket["key"]["ip"])
                            self.assertTrue(any(address.version == network.version and address in network
                                                for network in networks), bucket)
            finally:
                response = await client.delete(f"/{index}")
                response.raise_for_status()


class SuggestionProvenanceTests(unittest.TestCase):
    def test_selected_agents_and_derived_description(self):
        enrichment = {
            "dhcp": {"hostname": "dhcp-host", "mac_vendor": "Vendor"},
            "dns": {"hostnames": ["dns-host"]},
            "connection_profile": {"traffic_profile": {"role": "server", "confidence": 0.6}},
            "os_fingerprint": {"os_summary": {"os_family": "Linux", "confidence": 0.8}},
            "alerts": {"total_alerts": 2},
            "smb": {"shares": ["public"]},
        }
        fields, provenance = discovery._build_suggestions_with_provenance(
            "192.0.2.1", enrichment, 7, "synthetic")
        self.assertEqual(fields, discovery.build_suggested_fields("192.0.2.1", enrichment))
        self.assertEqual(provenance["system_name"]["agents"], ["dhcp"])
        self.assertEqual(provenance["dns_names"]["agents"], ["dns"])
        self.assertEqual(provenance["device_type"]["agents"], ["connection_profile"])
        self.assertEqual(provenance["device_type"]["confidence"], 0.6)
        self.assertEqual(provenance["os"]["confidence"], 0.8)
        self.assertEqual(provenance["os_version"]["kind"], "default")
        self.assertIsNone(provenance["os_version"]["data_source_id"])
        self.assertEqual(provenance["description"]["agents"],
                         ["alerts", "connection_profile", "dhcp", "smb"])
        self.assertEqual(set(fields), set(provenance))
        for field, info in provenance.items():
            self.assertEqual(info["value"], fields[field])
            self.assertIsNone(info["observed_at"])
            if info["kind"] == "enrichment":
                self.assertEqual((info["data_source_id"], info["data_source_name"]),
                                 (7, "synthetic"))

    def test_dns_fallback_and_router_override(self):
        enrichment = {
            "dns": {"hostnames": ["long.example", "a.example"]},
            "connection_profile": {"traffic_profile": {"role": "server", "confidence": 0.7}},
            "network_device": {"device_class_hint": "router", "device_class_confidence": 0.5},
            "network_inference": {"gateway_guess": "192.0.2.8"},
        }
        fields, provenance = discovery._build_suggestions_with_provenance(
            "192.0.2.8", enrichment, 4, "synthetic")
        self.assertEqual(fields["system_name"], "a.example")
        self.assertEqual(provenance["system_name"]["agents"], ["dns"])
        self.assertEqual(provenance["device_type"]["agents"], ["network_inference"])
        self.assertIsNone(provenance["device_type"]["confidence"])
        self.assertEqual(provenance["description"]["agents"], ["network_inference"])

    def test_absent_details_remain_null(self):
        fields, provenance = discovery._build_suggestions_with_provenance(
            "192.0.2.1", {"connection_profile": {"traffic_profile": {"role": "client"}}})
        self.assertEqual(fields["device_type"], "Client")
        self.assertEqual(provenance["device_type"]["agents"], ["connection_profile"])
        self.assertIsNone(provenance["device_type"]["observed_at"])
        self.assertIsNone(provenance["device_type"]["confidence"])
        self.assertIsNone(provenance["device_type"]["data_source_id"])
        self.assertIsNone(provenance["device_type"]["data_source_name"])


@unittest.skipUnless(os.getenv("METIS_DISPOSABLE_TEST_DSN"), "requires disposable PostgreSQL DSN")
class ProvenancePersistenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dsn = os.environ["METIS_DISPOSABLE_TEST_DSN"]
        cls.schema = "provenance_" + uuid.uuid4().hex
        with psycopg2.connect(cls.dsn) as conn, conn.cursor() as cur:
            cur.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(cls.schema)))
            cur.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(cls.schema)))
            cur.execute("""
                CREATE TABLE ipam_discoveries (
                    id serial PRIMARY KEY, ip_address text NOT NULL, data_source_id int,
                    data_source_name text, first_seen timestamp, last_seen timestamp,
                    times_seen int DEFAULT 1, suggested_fields jsonb DEFAULT '{}',
                    enrichment jsonb DEFAULT '{}', status text DEFAULT 'pending',
                    location_status text DEFAULT 'unverified', network_location text,
                    accepted_network_location text, updated_at timestamp DEFAULT now(),
                    UNIQUE(ip_address, data_source_id));
                CREATE TABLE ipam_discovery_location_mappings (
                    id serial PRIMARY KEY, data_source_id int, subnet cidr, network_location text);
            """)
            migration = pathlib.Path(__file__).resolve().parents[1] / "migrations" / "0012_ipam_discovery_mapping_lock.sql"
            cur.execute(migration.read_text(encoding="utf-8"))
        cls.db = DatabaseHandler.__new__(DatabaseHandler)
        cls.db.get_connection = lambda: psycopg2.connect(cls.dsn, options=f"-c search_path={cls.schema}")
        cls.db.return_connection = lambda conn: conn.close()

    @classmethod
    def tearDownClass(cls):
        with psycopg2.connect(cls.dsn) as conn, conn.cursor() as cur:
            cur.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(cls.schema)))

    def test_json_round_trip_and_location_invalidation(self):
        fields, provenance = discovery._build_suggestions_with_provenance(
            "192.0.2.1", {"dhcp": {"hostname": "synthetic"}}, 1, "source")
        fields["network_location"] = "Site A"
        provenance["network_location"] = discovery._location_suggestion_provenance("Site A", 1, "source")
        metadata = {"version": 1, "fields": provenance}
        did = self.db.upsert_ipam_discovery(
            "192.0.2.1", 1, "source", suggested_fields=fields,
            enrichment={"suggestion_provenance": metadata},
            location_status="mapped", network_location="Site A")
        self.assertIsNotNone(did)
        stored = self.db.get_ipam_discovery_by_id(did)
        self.assertEqual(stored["enrichment"]["suggestion_provenance"], metadata)
        with self.db.get_connection() as conn, conn.cursor() as cur:
            cur.execute("""INSERT INTO ipam_discovery_location_mappings
                           (data_source_id, subnet, network_location)
                           VALUES (1, '192.0.2.0/24', 'Site B')""")
        stored = self.db.get_ipam_discovery_by_id(did)
        self.assertNotIn("network_location", stored["suggested_fields"])
        # Consumers must only show metadata for a present, matching value.
        self.assertIn("network_location", stored["enrichment"]["suggestion_provenance"]["fields"])
        fields, provenance = discovery._build_suggestions_with_provenance(
            "192.0.2.1", {"network_inference": {"vlans_detected": [42]}}, 1, "source")
        self.assertEqual(self.db.upsert_ipam_discovery(
            "192.0.2.1", 1, "source", suggested_fields=fields,
            enrichment={"suggestion_provenance": {"version": 1, "fields": provenance}}), did)
        stored = self.db.get_ipam_discovery_by_id(did)
        self.assertEqual(stored["suggested_fields"]["system_name"], "synthetic")
        # Older merged suggestions have no provenance in this snapshot.
        self.assertNotIn("system_name", stored["enrichment"]["suggestion_provenance"]["fields"])
        self.assertEqual(stored["enrichment"]["suggestion_provenance"]["fields"]["vlan"]["value"], 42)


class PassiveMacObservationTests(unittest.TestCase):
    def setUp(self):
        self.ip = "192.0.2.10"
        self.macs = {"mac_as_source": {"mac": {"buckets": [{
            "key": "02:00:00:00:00:10",
            "last_seen": {"value_as_string": "2026-06-01T10:00:00Z"},
        }]}}}

    def test_requires_single_mac_with_explicit_event_timestamp(self):
        result = discovery._passive_mac_event_observation(self.macs, self.ip)
        self.assertEqual(result, {
            "ip": self.ip, "mac_address": "02:00:00:00:00:10",
            "observed_at": "2026-06-01T10:00:00+00:00",
            "provenance": "elasticsearch_event",
        })

    def test_ambiguous_macs_missing_or_untrustworthy_time_never_refresh(self):
        ambiguous = copy.deepcopy(self.macs)
        ambiguous["mac_as_dest"] = {"mac": {"buckets": [{
            "key": "02:00:00:00:00:11",
            "last_seen": {"value_as_string": "2026-06-01T11:00:00Z"},
        }]}}
        no_time = copy.deepcopy(self.macs)
        no_time["mac_as_source"]["mac"]["buckets"][0]["last_seen"] = {
            "value_as_string": "2026-06-01T10:00:00"}
        future = copy.deepcopy(self.macs)
        future["mac_as_source"]["mac"]["buckets"][0]["last_seen"] = {
            "value_as_string": "2999-06-01T10:00:00Z"}
        truncated = copy.deepcopy(self.macs)
        truncated["mac_as_source"]["mac"]["sum_other_doc_count"] = 1
        malformed = copy.deepcopy(self.macs)
        malformed["mac_as_dest"] = {"mac": {"buckets": [{
            "key": "not-a-mac",
            "last_seen": {"value_as_string": "2026-06-01T11:00:00Z"},
        }]}}
        for value in (ambiguous, no_time, future, truncated, malformed):
            with self.subTest(value=value):
                self.assertIsNone(discovery._passive_mac_event_observation(value, self.ip))


class Database:
    def __init__(self, fail=False, hosts=None, location_counts=None, mappings=None, host_locations=None):
        self.writes = []
        self.fail = fail
        self.hosts = hosts or []
        self.location_counts = location_counts or {}
        self.mappings = mappings or []
        self.host_locations = host_locations or {}

    def get_discovery_location_mappings(self):
        return [{"id": i, **mapping} for i, mapping in enumerate(self.mappings, 1)]

    def get_ipam_host_locations(self):
        return self.host_locations

    def get_all_ipam_networks(self):
        return self.hosts

    def get_ipam_host_location_counts(self):
        return self.location_counts

    def get_ipam_discoveries(self, **kwargs):
        return {"entries": [], "total": 0}

    def upsert_ipam_discovery(self, **kwargs):
        self.writes.append(kwargs)
        return None if self.fail else len(self.writes)


class NetworkPaginationTests(unittest.IsolatedAsyncioTestCase):
    async def test_source_connection_contract_and_strict_schema_failure(self):
        source = ElasticsearchDataSource(1, "synthetic", {}, {}, [])
        source._configured = True

        class Client:
            async def get(self, path):
                if path == "":
                    return Response({"cluster_name": "synthetic", "version": {"number": "8"}})
                raise httpx.ConnectError("synthetic transport failure")

        with patch.object(source, "_get_client", return_value=Client()), \
             patch("data_sources_service.enforce_trusted_target_policy"):
            self.assertTrue((await source.test_connection())["ok"])
            self.assertEqual(await source.discover_schema(), [])
            with self.assertRaises(httpx.ConnectError):
                await source.discover_schema_for_ipam()

    async def test_pages_all_index_batches_and_merges_counts(self):
        class Client:
            def __init__(self):
                self.calls = []

            async def post(self, url, json, timeout):
                self.calls.append((url, copy.deepcopy(json)))
                comp = json["aggs"]["unique_ips"]["composite"]
                field = comp["sources"][0]["ip"]["terms"]["field"]
                buckets, after = [], None
                if field == "source.ip":
                    if "idx-10" in url:
                        buckets = [{"key": {"ip": "10.0.0.1"}, "doc_count": 3}]
                    elif "after" not in comp:
                        buckets = [{"key": {"ip": f"10.0.{i // 256}.{i % 256}"},
                                    "doc_count": 1} for i in range(500)]
                        after = {"ip": "10.0.1.243"}
                    else:
                        buckets = [{"key": {"ip": "10.0.2.1"}, "doc_count": 2}]
                agg = {"buckets": buckets}
                if after:
                    agg["after_key"] = after
                return Response({"aggregations": {"unique_ips": agg}})

        client = Client()
        indices = [{"name": f"idx-{i}", "data_type": "network_connections",
                    "docs_count": 1} for i in range(11)]
        result = await discovery.NetworkConnectionsAgent().discover(Source(client=client, indices=indices))
        by_ip = {x["ip_address"]: x for x in result}
        self.assertEqual(len(by_ip), 501)
        self.assertEqual(by_ip["10.0.0.1"]["times_seen"], 4)
        self.assertEqual(by_ip["10.0.2.1"]["times_seen"], 2)
        self.assertTrue(any("idx-10" in url for url, _ in client.calls))
        self.assertTrue(any("after" in body["aggs"]["unique_ips"]["composite"]
                            for _, body in client.calls))
        self.assertEqual(result.errors, [])
        self.assertEqual(result.truncations, [])

    async def test_scheduled_queries_apply_cidr_ranges_at_elasticsearch(self):
        class Client:
            def __init__(self):
                self.searches = []
                self.mapping_checks = []

            async def get(self, url):
                self.mapping_checks.append(url)
                return Response({"fields": {
                    "source.ip": {"ip": {"searchable": True, "aggregatable": True}},
                    "destination.ip": {"keyword": {"searchable": True, "aggregatable": True}},
                }})

            async def post(self, url, json, timeout):
                self.searches.append(copy.deepcopy(json))
                field = json["aggs"]["unique_ips"]["composite"]["sources"][0]["ip"]["terms"]["field"]
                ip = "10.1.2.3" if field == "source.ip" else "10.9.2.3"
                return Response({"aggregations": {"unique_ips": {
                    "buckets": [{"key": {"ip": ip}, "doc_count": 1}]}}})

        client = Client()
        source = Source(client=client, indices=[
            {"name": "synthetic-conn", "data_type": "network_connections", "docs_count": 1}
        ])
        result = await discovery.NetworkConnectionsAgent().discover(
            source, allowed_networks=["10.1.0.0/16", "2001:db8:1::/48"])
        self.assertEqual([item["ip_address"] for item in result], ["10.1.2.3"])
        self.assertEqual(len(client.searches), 1)
        body = client.searches[0]
        filters = body["query"]["bool"]["filter"]
        self.assertIn({"exists": {"field": "source.ip"}}, filters)
        cidr_filter = filters[1]["bool"]
        self.assertEqual(cidr_filter["minimum_should_match"], 1)
        self.assertEqual(cidr_filter["should"], [
            {"range": {"source.ip": {"gte": "10.1.0.0", "lte": "10.1.255.255"}}},
            {"range": {"source.ip": {
                "gte": "2001:db8:1::", "lte": "2001:db8:1:ffff:ffff:ffff:ffff:ffff"}}},
        ])
        self.assertIn("field_caps", client.mapping_checks[0])
        self.assertEqual(len(result.scope_skipped_fields), 6)

    async def test_scheduled_query_fails_closed_when_no_ip_fields_are_supported(self):
        class Client:
            def __init__(self):
                self.searches = []

            async def get(self, url):
                return Response({"fields": {
                    "source.ip": {"keyword": {"searchable": True, "aggregatable": True}}
                }})

            async def post(self, url, json, timeout):
                self.searches.append(json)
                raise AssertionError("an unsupported mapping must never receive a search")

        client = Client()
        source = Source(client=client, indices=[
            {"name": "synthetic-conn", "data_type": "network_connections", "docs_count": 1}
        ])
        result = await discovery.NetworkConnectionsAgent().discover(
            source, allowed_networks=["192.0.2.0/24"])
        self.assertEqual(client.searches, [])
        self.assertEqual(result, [])
        self.assertEqual(result.scope_errors[0]["reason"], "no_supported_ip_fields")

    async def test_scheduled_query_rejects_mapped_ipv6_cidr(self):
        source = Source(client=object(), indices=[])
        with self.assertRaises(ValueError):
            await discovery.NetworkConnectionsAgent().discover(
                source, allowed_networks=["::ffff:192.0.2.0/120"])

    async def test_failures_and_page_budget_reported(self):
        class Client:
            async def post(self, url, json, timeout):
                field = json["aggs"]["unique_ips"]["composite"]["sources"][0]["ip"]["terms"]["field"]
                if field == "destination.ip":
                    return Response({"timed_out": True})
                return Response({"aggregations": {"unique_ips": {
                    "buckets": [{"key": {"ip": "10.0.0.1"}, "doc_count": 1}],
                    "after_key": {"ip": "10.0.0.1"}}}})

        source = Source(client=Client(), indices=[{"name": "idx", "data_type": "network_connections", "docs_count": 1}])
        with patch.object(discovery, "NETWORK_MAX_PAGES_PER_FIELD_BATCH", 1):
            result = await discovery.NetworkConnectionsAgent().discover(source)
        self.assertTrue(any(x["field"] == "destination.ip" for x in result.errors))
        self.assertTrue(any(x["reason"] == "page_limit" for x in result.truncations))

    async def test_request_budget_marks_unqueried_batches(self):
        class Client:
            def __init__(self):
                self.count = 0

            async def post(self, url, json, timeout):
                self.count += 1
                return Response({"aggregations": {"unique_ips": {"buckets": []}}})

        client = Client()
        source = Source(client=client, indices=[
            {"name": f"idx-{i}", "data_type": "network_connections", "docs_count": 1}
            for i in range(11)
        ])
        with patch.object(discovery, "NETWORK_MAX_REQUESTS", 1):
            result = await discovery.NetworkConnectionsAgent().discover(source)
        self.assertEqual(client.count, 1)
        self.assertTrue(any("idx-10" in x["indices"] and x["reason"] == "request_limit"
                            for x in result.truncations))

    async def test_other_agents_report_terms_and_index_truncation(self):
        class Client:
            async def post(self, url, json, timeout):
                return Response({"aggregations": {"unique_ips": {
                    "buckets": [], "sum_other_doc_count": 3}}})

        source = Source(client=Client(), indices=[
            {"name": f"idx-{i}", "data_type": "dns", "docs_count": 1}
            for i in range(11)
        ])
        result = await discovery.DNSDiscoveryAgent().discover(source)
        self.assertIn("index_limit", [x["reason"] for x in result.truncations])
        self.assertIn("terms_limit", [x["reason"] for x in result.truncations])


class OrchestratorTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        guard = patch.object(discovery, "DiscoveryMappingGuard")
        guard.start()
        self.addCleanup(guard.stop)

    async def test_source_identity_and_per_source_enrichment(self):
        class Agent:
            name = "test"

            async def discover(self, source, **kwargs):
                return [{"ip_address": "10.1.2.3", "times_seen": source.source_id}]

        class Enricher:
            name = "test"

            async def enrich(self, ip, source, **kwargs):
                return {"source": source.source_id}

        db = Database()
        manager = SimpleNamespace(get_es_sources=lambda: [Source(1), Source(2)])
        with patch.object(discovery, "DISCOVERY_AGENTS", [Agent()]), \
             patch.object(discovery, "ENRICHMENT_AGENTS", [Enricher()]):
            result = await discovery.run_discovery(manager, db)
        self.assertEqual(result["discovered"], 2)
        self.assertEqual(result["enriched"], 2)
        self.assertEqual({(x["data_source_id"], x["enrichment"]["test"]["source"])
                          for x in db.writes}, {(1, 1), (2, 2)})

    async def test_scheduled_run_disables_unsafe_agents_and_enrichers_and_filters_results(self):
        class Agent:
            name = "network_connections"

            async def discover(self, source, allowed_networks, **kwargs):
                if allowed_networks != ["192.0.2.0/24"]:
                    raise AssertionError("query did not receive its approved CIDR")
                return [{"ip_address": "192.0.2.10", "times_seen": 1},
                        {"ip_address": "198.51.100.10", "times_seen": 1}]

        class Enricher:
            name = "unsafe_enricher"

            async def enrich(self, *args, **kwargs):
                raise AssertionError("scheduled runs must not invoke unscoped enrichers")

        db = Database()
        manager = SimpleNamespace(get_es_sources=lambda: [Source(1)])
        agent = Agent()
        with patch.object(discovery, "NetworkConnectionsAgent", return_value=agent), \
             patch.object(discovery, "ENRICHMENT_AGENTS", [Enricher()]):
            result = await discovery.run_discovery(
                manager, db, scope_by_source={1: ["192.0.2.0/24"]})
        self.assertEqual(result["discovered"], 1)
        self.assertEqual(result["enriched"], 0)
        self.assertEqual([write["ip_address"] for write in db.writes], ["192.0.2.10"])
        self.assertEqual(result["scheduled_scope"]["disabled_enrichers"], ["unsafe_enricher"])
        self.assertIn("ids_alerts", result["scheduled_scope"]["disabled_agents"])

    async def test_provenance_uses_enrichment_source_not_discovery_timestamps(self):
        class Agent:
            name = "test"

            async def discover(self, source, **kwargs):
                return [{"ip_address": "192.0.2.1", "first_seen": "2020-01-01",
                         "last_seen": "2020-01-02"}]

        class Enricher:
            name = "dhcp"

            async def enrich(self, ip, source, **kwargs):
                return {"hostname": f"host-{source.source_id}"}

        db = Database()
        manager = SimpleNamespace(get_es_sources=lambda: [Source(1), Source(2)])
        with patch.object(discovery, "DISCOVERY_AGENTS", [Agent()]), \
             patch.object(discovery, "ENRICHMENT_AGENTS", [Enricher()]):
            await discovery.run_discovery(manager, db)
        for write in db.writes:
            info = write["enrichment"]["suggestion_provenance"]["fields"]["system_name"]
            self.assertEqual(info["value"], write["suggested_fields"]["system_name"])
            self.assertEqual(info["data_source_id"], write["data_source_id"])
            self.assertEqual(info["agents"], ["dhcp"])
            self.assertIsNone(info["observed_at"])
            self.assertIsNone(info["confidence"])

    async def test_re_enrich_fallback_records_actual_source(self):
        class Enricher:
            name = "dns"

            async def enrich(self, ip, source, **kwargs):
                return {"hostnames": ["fallback.example"]}

        db = Database()
        db.get_ipam_discovery_by_id = lambda _: {
            "ip_address": "192.0.2.1", "data_source_id": 8,
            "data_source_name": "original", "location_status": "unverified",
        }
        manager = SimpleNamespace(get_es_sources=lambda: [Source(9)])
        with patch.object(discovery, "ENRICHMENT_AGENTS", [Enricher()]):
            result = await discovery.re_enrich_ip(manager, db, 1)
        self.assertEqual(result["enrichment_agents"], ["dns"])
        write = db.writes[0]
        info = write["enrichment"]["suggestion_provenance"]["fields"]["system_name"]
        self.assertEqual(write["data_source_id"], 8)
        self.assertEqual((info["data_source_id"], info["data_source_name"]), (9, "source-9"))
        self.assertEqual(info["agents"], ["dns"])

    async def test_no_results_keeps_source_agent_errors_and_truncations(self):
        class Agent:
            name = "test"

            async def discover(self, source, **kwargs):
                results = discovery.DiscoveryResults()
                results.errors.append({"error": "query failed"})
                results.truncations.append({"reason": "page_limit"})
                return results

        manager = SimpleNamespace(get_es_sources=lambda: [Source(1), Source(2, ok=False)])
        with patch.object(discovery, "DISCOVERY_AGENTS", [Agent()]):
            result = await discovery.run_discovery(manager, Database())
        self.assertEqual(result["discovered"], 0)
        self.assertEqual(result["source_errors"][0]["source_id"], 2)
        self.assertEqual(result["agent_errors"][0]["source_id"], 1)
        self.assertEqual(result["truncations"][0]["agent"], "test")

    async def test_enrichment_failures_are_reported_with_source(self):
        class Agent:
            name = "test"

            async def discover(self, source, **kwargs):
                return [{"ip_address": "10.1.2.3", "times_seen": 1}]

        class Enricher:
            name = "broken"

            async def enrich(self, ip, source, **kwargs):
                raise RuntimeError("unavailable")

        manager = SimpleNamespace(get_es_sources=lambda: [Source(4)])
        with patch.object(discovery, "DISCOVERY_AGENTS", [Agent()]), \
             patch.object(discovery, "ENRICHMENT_AGENTS", [Enricher()]):
            result = await discovery.run_discovery(manager, Database())
        self.assertEqual(result["enriched"], 1)
        self.assertEqual(result["enrichment_errors"][0]["source_id"], 4)
        self.assertEqual(result["enrichment_errors"][0]["agent"], "broken")

    async def test_failed_write_propagates_for_enriched_and_plain(self):
        class Agent:
            name = "test"

            async def discover(self, source, **kwargs):
                return [{"ip_address": "10.1.2.3", "times_seen": 1}]

        manager = SimpleNamespace(get_es_sources=lambda: [Source()])
        with patch.object(discovery, "DISCOVERY_AGENTS", [Agent()]), \
             patch.object(discovery, "ENRICHMENT_AGENTS", []):
            for max_enrich in (0, 1):
                with self.subTest(max_enrich=max_enrich), self.assertRaises(RuntimeError):
                    await discovery.run_discovery(manager, Database(fail=True), max_enrich=max_enrich)


class InventoryReconciliationTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        guard = patch.object(discovery, "DiscoveryMappingGuard")
        guard.start()
        self.addCleanup(guard.stop)

    def test_subnet_containers_do_not_match_hosts(self):
        match = discovery.DiscoveryAgent._ip_in_any_network
        self.assertFalse(match("10.1.2.4", {"10.1.2.0/24"}))
        self.assertFalse(match("2001:db8::4", {"2001:db8::/64", "2001:db8::/32"}))
        self.assertTrue(match("10.1.2.4", {"10.1.2.4/32"}))
        self.assertTrue(match("2001:db8::4", {"2001:DB8:0::4/128"}))

    async def test_unmapped_observations_are_retained_even_for_inventory_hosts(self):
        class Agent:
            name = "test"

            async def discover(self, source, existing_ips=None, **kwargs):
                self.received = existing_ips
                return [{"ip_address": "10.1.2.3", "times_seen": 1},
                        {"ip_address": "10.1.2.4", "times_seen": 1}]

        agent = Agent()
        db = Database(hosts=["10.1.2.3", "10.1.2.0/24"], location_counts={"10.1.2.3": 2})
        manager = SimpleNamespace(get_es_sources=lambda: [Source(1), Source(2)])
        with patch.object(discovery, "DISCOVERY_AGENTS", [agent]), \
             patch.object(discovery, "ENRICHMENT_AGENTS", []):
            result = await discovery.run_discovery(manager, db)
        self.assertEqual(agent.received, set())
        self.assertEqual({(w["ip_address"], w["data_source_id"]) for w in db.writes},
                         {(ip, source) for ip in ("10.1.2.3", "10.1.2.4") for source in (1, 2)})
        self.assertTrue(all(w["location_status"] == "unverified" for w in db.writes))
        self.assertTrue(all("network_location" not in w["suggested_fields"] for w in db.writes))
        reconciliation = result["inventory_reconciliation"]
        self.assertEqual(reconciliation["method"], "exact_ip_and_mapped_location")
        self.assertEqual(reconciliation["suppressed_observations"], 0)

    async def test_no_results_path_reports_inventory_matches(self):
        class Agent:
            name = "test"

            async def discover(self, source, **kwargs):
                return [{"ip_address": "2001:db8::5", "times_seen": 1,
                         "last_seen": "2026-06-01T10:00:00Z"}]

        class TrackingDatabase(Database):
            def __init__(self):
                super().__init__(host_locations={"2001:db8::5": {"Site A"}},
                                 mappings=[{"data_source_id": 1, "subnet": "2001:db8::/64",
                                            "network_location": "Site A"}])
                self.passive_updates = []

            def record_ipam_passive_observation(self, observation):
                self.passive_updates.append(observation)
                return {"updated": True}

        db = TrackingDatabase()
        manager = SimpleNamespace(get_es_sources=lambda: [Source(1)])
        with patch.object(discovery, "DISCOVERY_AGENTS", [Agent()]):
            result = await discovery.run_discovery(manager, db)
        self.assertEqual(result["discovered"], 0)
        self.assertEqual(result["inventory_reconciliation"]["suppressed_observations"], 1)
        self.assertTrue(result["inventory_reconciliation"]["location_verified"])
        self.assertEqual(result["inventory_observations_updated"], 0)
        self.assertEqual(db.passive_updates, [])

    async def test_overlapping_mappings_are_ambiguous_unless_same_location(self):
        class Agent:
            name = "test"
            async def discover(self, source, **kwargs):
                return [{"ip_address": "10.1.2.3"}, {"ip_address": "10.1.3.4"},
                        {"ip_address": "10.1.4.5"}]
        mappings = [
            {"data_source_id": 1, "subnet": "10.1.0.0/16", "network_location": "A"},
            {"data_source_id": 1, "subnet": "10.1.2.0/24", "network_location": "B"},
            {"data_source_id": 1, "subnet": "10.1.3.0/24", "network_location": "A"},
        ]
        db = Database(mappings=mappings, host_locations={"10.1.2.3": {"A"},
                      "10.1.3.4": {"A"}, "10.1.4.5": {"B"}})
        with patch.object(discovery, "DISCOVERY_AGENTS", [Agent()]), \
             patch.object(discovery, "ENRICHMENT_AGENTS", []):
            result = await discovery.run_discovery(SimpleNamespace(get_es_sources=lambda: [Source()]), db, max_enrich=0)
        self.assertEqual(result["inventory_reconciliation"]["suppressed_observations"], 1)
        writes = {w["ip_address"]: w for w in db.writes}
        self.assertEqual(writes["10.1.2.3"]["location_status"], "ambiguous")
        self.assertNotIn("network_location", writes["10.1.2.3"]["suggested_fields"])
        self.assertEqual(writes["10.1.4.5"]["suggested_fields"]["network_location"], "A")
        metadata = writes["10.1.4.5"]["enrichment"]["suggestion_provenance"]
        location = metadata["fields"]["network_location"]
        self.assertEqual(location["kind"], "location_mapping")
        self.assertEqual(location["value"], "A")
        self.assertEqual(location["agents"], [])
        self.assertIsNone(location["observed_at"])
        self.assertIsNone(location["confidence"])
        self.assertEqual(writes["10.1.2.3"]["enrichment"]["suggestion_provenance"]["fields"], {})

    async def test_inventory_read_failure_aborts_before_writes(self):
        class FailingDatabase(Database):
            def get_ipam_host_locations(self):
                raise RuntimeError("synthetic inventory failure")

        db = FailingDatabase()
        manager = SimpleNamespace(get_es_sources=lambda: [Source(1)])
        with self.assertRaisesRegex(RuntimeError, "synthetic inventory failure"):
            await discovery.run_discovery(manager, db)
        self.assertEqual(db.writes, [])


def _handler_with_cursor(cursor):
    handler = DatabaseHandler.__new__(DatabaseHandler)
    connection = MagicMock()
    connection.cursor.return_value = cursor
    handler.get_connection = lambda: connection
    handler.return_connection = MagicMock()
    return handler, connection


class DiscoveryDatabaseTests(unittest.TestCase):
    def test_host_inventory_keeps_ipv4_and_ipv6_hosts_only(self):
        cursor = MagicMock()
        cursor.fetchall.return_value = [
            ("10.0.0.5",), ("10.0.0.6/32",), (" 2001:DB8::5/128 ",), ("10.0.0.0/24",),
            ("2001:db8::/64",), ("2001:db8::7/32",), ("not-an-ip",), (None,), ("10.0.0.5",),
        ]
        handler, _ = _handler_with_cursor(cursor)
        self.assertEqual(handler.get_all_ipam_networks(), ["10.0.0.5", "10.0.0.6", "2001:db8::5"])

    def test_host_location_counts_use_explicit_hosts(self):
        cursor = MagicMock()
        cursor.fetchall.return_value = [
            ("10.0.0.5", "Site A"), ("10.0.0.5/32", "Site B"), ("10.0.0.5", "site a"),
            ("10.0.0.0/24", "Site C"),
        ]
        handler, _ = _handler_with_cursor(cursor)
        self.assertEqual(handler.get_ipam_host_location_counts(), {"10.0.0.5": 2})

    def test_inventory_and_stats_failures_are_raised(self):
        for method in ("get_all_ipam_networks", "get_ipam_host_location_counts", "get_discovery_stats"):
            with self.subTest(method=method):
                cursor = MagicMock()
                cursor.execute.side_effect = RuntimeError("synthetic read failure")
                handler, connection = _handler_with_cursor(cursor)
                with self.assertRaisesRegex(RuntimeError, "synthetic read failure"):
                    getattr(handler, method)()
                handler.return_connection.assert_called_once_with(connection)

    def test_stats_label_last_scan_as_record_update(self):
        cursor = MagicMock()
        cursor.fetchone.return_value = {"pending": 1, "accepted": 0, "dismissed": 0,
                                        "total": 1, "sources_used": 1, "last_scan": "synthetic-time"}
        handler, _ = _handler_with_cursor(cursor)
        stats = handler.get_discovery_stats()
        self.assertEqual(stats["last_scan"], "synthetic-time")
        self.assertEqual(stats["last_discovery_update"], "synthetic-time")
        self.assertEqual(stats["last_scan_basis"], "discovery_record_updated_at")


class DhcpPersistenceTests(unittest.TestCase):
    def test_failed_binding_update_rolls_back_and_propagates(self):
        handler = DatabaseHandler.__new__(DatabaseHandler)
        connection = MagicMock()
        connection.cursor.return_value.execute.side_effect = RuntimeError("synthetic write failure")
        handler.get_connection = lambda: connection
        handler.return_connection = MagicMock()
        with self.assertRaisesRegex(RuntimeError, "synthetic write failure"):
            handler.apply_dhcp_lease_bindings([{"ip": "10.1.2.3", "mac": "02:00:00:00:00:01"}])
        connection.rollback.assert_called_once()
        connection.commit.assert_not_called()
        handler.return_connection.assert_called_once_with(connection)


if __name__ == "__main__":
    unittest.main()
