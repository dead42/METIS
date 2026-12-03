import pathlib
import sys
import unittest
from unittest.mock import Mock

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from report_context import (
    is_report_ai_provider, leadership_facts, matched_intel, report_ioc_groups, report_scope, summary_metrics,
)


class ReportContextTests(unittest.TestCase):
    def test_report_iocs_preserve_valid_strings_when_stored_data_is_mixed(self):
        iocs = '{"ip_addresses":[" 198.51.100.11 ",12,null],"domains":"example.test"}'
        self.assertEqual(list(report_ioc_groups(iocs)), [("ip_addresses", ["198.51.100.11"])])

    def test_scope_keeps_selected_case_order_without_counting_duplicates(self):
        from datetime import date
        from unittest.mock import MagicMock

        conn = MagicMock()
        cursor = conn.cursor.return_value.__enter__.return_value
        cursor.fetchone.return_value = (2, date(2026, 1, 2), date(2026, 2, 3))
        ids, found, dates, generated = report_scope(conn, [31, 12, 31])
        self.assertEqual((ids, found, dates), ([31, 12], 2, "2026-01-02 to 2026-02-03"))
        self.assertTrue(generated.endswith("+00:00"))

    def test_leadership_distinguishes_recorded_status_from_security_outcome(self):
        facts, guidance = leadership_facts({"High": 1}, {"Closed": 1, "Open": 1})
        self.assertIn("High or Critical severity: 1", facts)
        self.assertIn("Open or In Progress: 1", facts)
        self.assertIn("verify any impact or containment claims", guidance)

    def test_no_indicators_never_falls_back_to_unrelated_intel(self):
        cursor = Mock()
        self.assertEqual(matched_intel(cursor, [
            {"id": 1, "iocs": {"domains": []}}, {"id": 2, "iocs": "not-json"},
        ]), [])
        cursor.execute.assert_not_called()

    def test_intel_matches_preserve_case_provenance_and_url_path_case(self):
        cursor = Mock()
        cursor.fetchall.return_value = [{
            "id": 5, "matched_values": [["domain", "example.test"], ["url", "https://example.test/Case"]],
        }]
        reports = matched_intel(cursor, [
            {"id": 2, "iocs": {"domains": ["Example.Test"], "urls": ["https://example.test/case"]}},
            {"id": 1, "iocs": {"urls": ["https://example.test/Case"]}},
            {"id": 3, "iocs": {"urls": ["https://example.test/case"]}},
        ])
        self.assertEqual(reports, [{"id": 5, "matched_case_ids": [1, 2]}])

    def test_ai_metrics_do_not_include_record_text_and_count_distinct_rules(self):
        metrics = summary_metrics({
            "investigation_count": 2, "severity": {"High": 1},
            "rules": [{"rule_id": 1, "name": "sensitive title", "false_positives": 1},
                      {"rule_id": 1, "name": "sensitive title", "false_positives": 0}],
            "hunts": [{"completed": 1, "phases": 2, "title": "sensitive hunt"}],
            "techniques": [("T1059", "Technique", 1, 0)],
            "intel": [{"title": "sensitive intel"}],
        })
        self.assertTrue(all(type(value) is int for value in metrics.values()))
        self.assertEqual(metrics["linked_detection_rules"], 1)
        self.assertEqual(metrics["techniques_with_no_active_linked_rule"], 1)

    def test_report_ai_accepts_the_configured_openai_compatible_provider(self):
        config = {"provider": "openai", "default_model": "m"}
        for endpoint in ("http://host.docker.internal:11434/v1", "https://api.example.com/v1"):
            with self.subTest(endpoint=endpoint):
                self.assertTrue(is_report_ai_provider({**config, "base_url": endpoint}))
        for endpoint in ("http://user@evil.test/", "ftp://api.example.com/v1", ""):
            with self.subTest(endpoint=endpoint):
                self.assertFalse(is_report_ai_provider({**config, "base_url": endpoint}))
        self.assertFalse(is_report_ai_provider({"provider": "openai", "default_model": "", "base_url": "https://api.example.com/v1"}))
        self.assertFalse(is_report_ai_provider({"provider": "anthropic", "default_model": "m", "base_url": "https://api.example.com/v1"}))
