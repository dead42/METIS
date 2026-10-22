import pathlib
import sys
import unittest
from unittest.mock import Mock, patch

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from database import DatabaseHandler
from ipam_discovery_service import DiscoveryAgent, EnrichmentAgent


class FakeCursor:
    def __init__(self, rows):
        self._rows = rows
        self.rowcount = len(rows)

    def execute(self, *args, **kwargs):
        return None

    def fetchall(self):
        return self._rows

    def close(self):
        return None


class IpamQuickWinsTests(unittest.TestCase):
    def test_discovery_agent_is_abstract(self):
        with self.assertRaises(TypeError):
            DiscoveryAgent()

    def test_enrichment_agent_is_abstract(self):
        with self.assertRaises(TypeError):
            EnrichmentAgent()

    def test_get_ipam_entry_history_reads_audit_log(self):
        db = DatabaseHandler()
        fake_rows = [
            {
                "action": "create_ipam_entry",
                "category": "ipam",
                "actor_name": "qa",
                "target_id": 101,
                "created_at": "2026-08-25T10:00:00",
            },
            {
                "action": "update_ipam_entry",
                "category": "ipam",
                "actor_name": "qa",
                "target_id": 101,
                "created_at": "2026-08-25T10:05:00",
            },
        ]

        fake_conn = Mock()
        fake_conn.cursor.return_value = FakeCursor(fake_rows)

        with patch.object(db, "get_connection", return_value=fake_conn), \
             patch.object(db, "return_connection"): 
            history = db.get_ipam_entry_history(101)

        self.assertTrue(history)
        actions = {item.get("action") for item in history}
        self.assertIn("create_ipam_entry", actions)
        self.assertIn("update_ipam_entry", actions)


if __name__ == "__main__":
    unittest.main()
