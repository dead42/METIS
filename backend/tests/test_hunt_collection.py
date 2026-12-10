"""Hunt results gathered from Security Onion must not read missing data as 'no hits'."""

import pathlib
import sys
import unittest

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from security_onion_service import hunt_result_from_collection

WINDOW = {"start": "2026-12-03T00:00:00+00:00", "end": "2026-12-10T00:00:00+00:00"}


def readiness(alerts=100, zeek=100):
    return {"source_id": 1, "source_name": "grid", "window": WINDOW, "alerts_events": alerts, "zeek_events": zeek}


def summary(ips=("10.0.0.5",), domains=(), alerts=0, zeek=0, dns=0, alert_rows=()):
    return {
        "source_name": "grid", "time_range": "7d",
        "indicators": {"ip": list(ips), "domain": list(domains)},
        "alerts": {"total": alerts, "top_rules": [{"key": "ET TROJAN x", "count": alerts}] if alerts else [], "alerts": list(alert_rows)},
        "hosts": [{"ip": ip, "zeek_events": zeek} for ip in ips],
        "domains": [{"domain": d, "dns_queries": dns} for d in domains],
    }


class HuntCollectionResultTests(unittest.TestCase):
    def test_hits_are_counted_and_scope_ips_with_activity_are_affected(self):
        rows = [{"source_ip": "10.0.0.5", "destination_ip": "203.0.113.9"}]
        out = hunt_result_from_collection(readiness(), summary(ips=("10.0.0.5", "10.0.0.6"), alerts=2, zeek=0, alert_rows=rows))
        self.assertEqual(out["result_type"], "hits_found")
        self.assertEqual(out["hit_count"], 2)
        self.assertEqual(out["affected_systems"], ["10.0.0.5"])
        self.assertEqual(out["collection"]["method"], "security_onion")

    def test_empty_search_with_source_data_is_no_hits(self):
        out = hunt_result_from_collection(readiness(), summary())
        self.assertEqual(out["result_type"], "no_hits")
        self.assertEqual(out["hit_count"], 0)

    def test_empty_search_without_source_data_is_inconclusive(self):
        out = hunt_result_from_collection(readiness(alerts=0, zeek=0), summary())
        self.assertEqual(out["result_type"], "inconclusive")
        self.assertIn("Not enough source data", out["notes"])

    def test_domain_scope_needs_zeek_data_to_claim_no_hits(self):
        out = hunt_result_from_collection(readiness(alerts=50, zeek=0), summary(ips=(), domains=("bad.example",)))
        self.assertEqual(out["result_type"], "inconclusive")

    def test_unqueryable_dataset_is_never_no_hits(self):
        out = hunt_result_from_collection({**readiness(), "zeek_events": None, "zeek_error": "down"}, summary())
        self.assertEqual(out["result_type"], "inconclusive")
        self.assertIn("could not be queried", out["notes"])


if __name__ == "__main__":
    unittest.main()
