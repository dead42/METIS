import unittest
from datetime import datetime

from database import DatabaseHandler


class _Cursor:
    def __init__(self):
        self.query = None
        self.params = None

    def execute(self, query, params=()):
        self.query = query
        self.params = params

    def fetchall(self):
        return []


class _Connection:
    def __init__(self):
        self.cursor_instance = _Cursor()

    def cursor(self, **_kwargs):
        return self.cursor_instance


class TopologyEvidenceWindowTests(unittest.TestCase):
    def test_physical_link_query_accepts_observation_window(self):
        handler = DatabaseHandler.__new__(DatabaseHandler)
        connection = _Connection()
        handler.get_connection = lambda: connection
        handler.return_connection = lambda _connection: None
        start = datetime(2026, 8, 1)
        end = datetime(2026, 8, 8)

        self.assertEqual(handler.get_physical_links(observed_start=start, observed_end=end), [])
        self.assertIn('last_seen IS NULL OR last_seen >= %s', connection.cursor_instance.query)
        self.assertIn('first_seen IS NULL OR first_seen <= %s', connection.cursor_instance.query)
        self.assertEqual(connection.cursor_instance.params, (start, end))


if __name__ == '__main__':
    unittest.main()