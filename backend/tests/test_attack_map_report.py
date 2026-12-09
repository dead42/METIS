"""Focused tests for report-safe attack-map connection formatting."""

import pathlib
import sys
import unittest

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from attack_map_report import connection_report_rows  # noqa: E402


class AttackMapReportTests(unittest.TestCase):
    def test_connection_report_preserves_direction_evidence_and_provenance(self):
        rows = connection_report_rows(
            [{'id': 'a', 'label': 'Workstation'}, {'id': 'b', 'label': 'Server'}],
            [{
                'from': 'a',
                'to': 'b',
                'bidirectional': True,
                'label': 'SMB session',
                'evidence_status': 'observed',
                'step': 2,
                'timestamp': '2026-12-09T10:00:00Z',
                'technique': 'T1021.002',
                'evidence': ['sensor event 123', 'case note 4'],
                'provenance': {
                    'source': 'Security Onion',
                    'time_range': {'start': '10:00Z', 'end': '10:05Z'},
                },
            }],
        )

        self.assertEqual(rows[0], {
            'from': 'Workstation',
            'to': 'Server',
            'direction': '<->',
            'label': 'SMB session',
            'evidence_status': 'observed',
            'step': '2',
            'timestamp': '2026-12-09T10:00:00Z',
            'technique': 'T1021.002',
            'evidence': 'sensor event 123; case note 4',
            'source': 'Security Onion',
            'time_range': '10:00Z – 10:05Z',
        })

    def test_legacy_or_invalid_status_defaults_to_unverified(self):
        rows = connection_report_rows(
            [{'id': 'a', 'label': 'A'}, {'id': 'b', 'label': 'B'}],
            [
                {'from': 'a', 'to': 'b', 'label': 'legacy link'},
                {'from': 'b', 'to': 'a', 'evidence_status': ['observed'], 'step': 0},
            ],
        )

        self.assertEqual(rows[0]['evidence_status'], 'unverified')
        self.assertEqual(rows[0]['direction'], '->')
        self.assertEqual(rows[0]['label'], 'legacy link')
        self.assertEqual(rows[1]['evidence_status'], 'unverified')
        self.assertEqual(rows[1]['step'], '')


if __name__ == '__main__':
    unittest.main()
