"""Attack map validation and the revision check that stops one save overwriting another."""

import pathlib
import sys
import unittest
from unittest.mock import MagicMock

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from attack_map import MAX_NODES, AttackMapError, clean_attack_map  # noqa: E402


def _node(node_id, **extra):
    return {'id': node_id, 'type': 'server', 'x': 10, 'y': 20, 'label': node_id, 'tags': [], **extra}


class CleanAttackMapTests(unittest.TestCase):
    def test_valid_map_keeps_its_content_and_drops_unknown_top_level_keys(self):
        cleaned = clean_attack_map({
            'nodes': [_node('a', ipam={'id': 7, 'network': '10.0.0.5'}, locked=True), _node('b')],
            'connections': [{'id': 'c1', 'from': 'a', 'to': 'b', 'color': 'red', 'label': 'RDP', 'bidirectional': True}],
            'zones': [{'id': 'z1', 'x': 0, 'y': 0, 'w': 200, 'h': 100, 'label': 'DMZ', 'color': 'blue'}],
            'view': {'x': 0, 'y': 0, 'w': 1200, 'h': 800},
            'base_revision': 3, 'revision': 99, 'anything': 'else',
        })
        self.assertEqual(set(cleaned), {'nodes', 'connections', 'zones', 'view'})
        self.assertEqual(cleaned['nodes'][0]['ipam'], {'id': 7, 'network': '10.0.0.5'})
        self.assertTrue(cleaned['nodes'][0]['locked'])
        self.assertTrue(cleaned['connections'][0]['bidirectional'])

    def test_connection_to_a_missing_device_is_rejected(self):
        for target in ('gone', []):
            with self.subTest(target=target), self.assertRaises(AttackMapError):
                clean_attack_map({
                    'nodes': [_node('a')],
                    'connections': [{'id': 'c1', 'from': 'a', 'to': target}],
                })

    def test_malformed_maps_are_refused_with_a_readable_reason(self):
        cases = {
            'not a map': ['nodes'],
            'nodes not a list': {'nodes': 'x'},
            'position not a number': {'nodes': [_node('a', x='left')]},
            'position not finite': {'nodes': [_node('a', y=float('inf'))]},
            'duplicate ids': {'nodes': [_node('a'), _node('a')]},
            'label too long': {'nodes': [_node('a', label='x' * 201)]},
            'too many devices': {'nodes': [_node(f'n{i}') for i in range(MAX_NODES + 1)]},
            'zone without size': {'zones': [{'id': 'z', 'x': 0, 'y': 0, 'w': 0, 'h': 10}]},
        }
        for name, payload in cases.items():
            with self.subTest(name):
                with self.assertRaises(AttackMapError) as raised:
                    clean_attack_map(payload)
                self.assertNotIn('Traceback', str(raised.exception))

    def test_oversized_map_is_refused(self):
        nodes = [_node(f'n{i}', description='d' * 4000) for i in range(400)]
        with self.assertRaises(AttackMapError):
            clean_attack_map({'nodes': nodes})

    def test_connection_evidence_metadata_is_validated_and_preserved(self):
        edge = {
            'id': 'c', 'from': 'a', 'to': 'b', 'evidence_status': 'observed',
            'step': 1, 'timestamp': '2026-12-09T15:00:00Z', 'technique': 'T1078',
            'evidence': 'Finding #42', 'evidence_comment_id': 42,
        }
        payload = {'nodes': [_node('a'), _node('b')], 'connections': [edge]}
        saved = clean_attack_map(payload)['connections'][0]
        for key in ('evidence_status', 'step', 'timestamp', 'technique', 'evidence', 'evidence_comment_id'):
            self.assertEqual(saved[key], edge[key])
        for field, value in [('evidence_status', 'confirmed'), ('step', 0), ('step', True),
                             ('timestamp', '2026-12-09T15:00:00'), ('technique', 'T999'),
                             ('evidence_comment_id', -1)]:
            with self.subTest(field=field, value=value), self.assertRaises(AttackMapError):
                clean_attack_map({**payload, 'connections': [{**edge, field: value}]})


class SaveAttackMapRevisionTests(unittest.TestCase):
    def _handler(self, stored):
        from database import DatabaseHandler

        handler = DatabaseHandler.__new__(DatabaseHandler)
        self.cursor = MagicMock()
        self.cursor.fetchone.return_value = None if stored is None else {'attack_map': stored}
        self.conn = MagicMock()
        self.conn.cursor.return_value = self.cursor
        handler.get_connection = MagicMock(return_value=self.conn)
        handler.return_connection = MagicMock()
        return handler

    def _updates(self):
        return [call for call in self.cursor.execute.call_args_list if call.args[0].lstrip().startswith('UPDATE')]

    def test_save_from_the_current_revision_stores_the_next_one(self):
        handler = self._handler({'nodes': [_node('a')], 'revision': 4})
        result = handler.save_attack_map(1, {'nodes': [_node('a'), _node('b')]}, base_revision=4)
        self.assertEqual(result, {'status': 'saved', 'revision': 5, 'created': False})
        self.assertIn('"revision": 5', self._updates()[0].args[1][0])
        self.conn.commit.assert_called_once()

    def test_save_from_an_older_revision_is_refused_and_writes_nothing(self):
        handler = self._handler({'nodes': [_node('a')], 'revision': 4})
        result = handler.save_attack_map(1, {'nodes': []}, base_revision=3)
        self.assertEqual(result, {'status': 'conflict', 'revision': 4})
        self.assertEqual(self._updates(), [])
        self.conn.commit.assert_not_called()

    def test_first_save_and_maps_saved_before_revisions_start_at_zero(self):
        for stored in (None, {}, {'nodes': [_node('a')]}):
            with self.subTest(stored=stored):
                handler = self._handler(stored)
                if stored is None:
                    self.cursor.fetchone.return_value = {'attack_map': None}
                result = handler.save_attack_map(1, {'nodes': [_node('a')]}, base_revision=0)
                self.assertEqual(result['status'], 'saved')
                self.assertEqual(result['revision'], 1)

    def test_missing_investigation_is_reported(self):
        handler = self._handler(None)
        self.assertEqual(handler.save_attack_map(1, {'nodes': []}, base_revision=0), {'status': 'not_found'})


if __name__ == '__main__':
    unittest.main()
