import json
import pathlib
import sys
import unittest

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from database import DatabaseHandler


class _Cursor:
    def __init__(self, source=None, existing_template=None):
        self.source = source or {}
        self.existing_template = existing_template
        self.query = ""
        self.params = ()
        self.calls = []
        self.next_id = 300

    def execute(self, query, params=()):
        self.query = query
        self.params = params
        self.calls.append((query, params))

    def fetchone(self):
        if self.query.startswith("SELECT * FROM hunt_operations"):
            return self.source
        if "SELECT id FROM hunt_operations" in self.query:
            return self.existing_template
        if "INSERT INTO hunt_operations" in self.query:
            return {"id": 200}
        if "RETURNING id" in self.query:
            self.next_id += 1
            return {"id": self.next_id}
        return None

    def fetchall(self):
        if "FROM hunt_phases WHERE hunt_id" in self.query:
            return [{"id": 10, "name": "Collect", "sort_order": 0,
                     "assigned_analysts": [9], "data_sources": ["EDR"]}]
        if "FROM hunt_hypotheses WHERE hunt_id" in self.query:
            return [{"id": 20, "title": "Test hypothesis", "phase_id": 10,
                     "status": "confirmed", "verdict_rationale": "old result",
                     "data_sources": "EDR", "priority": "primary", "sort_order": 0}]
        if "FROM hunt_evidence WHERE hunt_id" in self.query:
            return [{"id": 30, "phase_id": 10, "evidence_type": "observation",
                     "title": "Example", "content": "Illustrative only", "tags": ["example"]}]
        if "JOIN hunt_phases p ON p.id = s.phase_id" in self.query:
            return [{"id": 40, "phase_id": 10, "title": "Review", "assignee": "analyst",
                     "priority": "high", "sort_order": 0, "done": True,
                     "due_date": "2026-01-01", "parent_subtask_id": None}]
        return []

    def close(self):
        pass


class _Connection:
    def __init__(self, cursor):
        self.cursor_instance = cursor

    def cursor(self, **_kwargs):
        return self.cursor_instance

    def commit(self):
        pass

    def rollback(self):
        pass


class HuntOpsReferenceTemplateTests(unittest.TestCase):
    def _handler(self, cursor):
        handler = DatabaseHandler.__new__(DatabaseHandler)
        connection = _Connection(cursor)
        handler.get_connection = lambda: connection
        handler.return_connection = lambda _connection: None
        return handler

    def test_reference_template_seed_is_idempotent(self):
        cursor = _Cursor(existing_template={"id": 77})
        hunt_id = self._handler(cursor).ensure_huntops_reference_template()

        self.assertEqual(hunt_id, 77)
        self.assertFalse(any("INSERT INTO" in query for query, _ in cursor.calls))

    def test_reference_template_seed_has_complete_safe_guide_content(self):
        cursor = _Cursor()
        hunt_id = self._handler(cursor).ensure_huntops_reference_template()

        self.assertEqual(hunt_id, 200)
        insert = next((params for query, params in cursor.calls
                       if "INSERT INTO hunt_operations" in query), None)
        self.assertIsNotNone(insert)
        operation_query = next(query for query, _ in cursor.calls
                               if "INSERT INTO hunt_operations" in query)
        columns = operation_query.split("(", 1)[1].split(")", 1)[0].split(", ")
        guide = dict(zip(columns, insert))

        self.assertEqual(guide["title"], "Hunt Ops Guide: Endpoint Persistence")
        self.assertIsNone(guide["timeframe_start"])
        self.assertIsNone(guide["timeframe_end"])
        self.assertIn("illustrative only", guide["mission"].lower())
        self.assertIn("authorization", guide["mission"].lower())
        self.assertIn("_system_reference", json.loads(guide["tags"]))
        self.assertTrue(json.loads(guide["starter_queries"]))
        self.assertTrue(json.loads(guide["follow_up_actions"]))

        for query, params in cursor.calls:
            if "INSERT INTO hunt_phases" in query:
                self.assertIn("not_started", query)
            if "INSERT INTO hunt_evidence" in query:
                self.assertTrue(any(
                    isinstance(value, str) and "Illustrative record only" in value
                    for value in params
                ))

    def test_clone_copies_plan_and_resets_execution_state_and_internal_tags(self):
        source = {
            "id": 5, "title": "Reference", "status": "completed",
            "tags": ["_template", "_system_reference", "guide"],
            "hypothesis": "Example hypothesis", "objective": "Example objective",
            "mitre_tactics": ["persistence"], "mitre_techniques": ["T1053.005"],
            "data_sources": ["EDR"], "known_gaps": [], "success_criteria": ["Document evidence"],
            "starter_queries": [{"name": "Example", "platform": "Other", "query": "example"}],
            "metrics": {"confirmed_findings": 0}, "follow_up_actions": ["Validate coverage"],
            "scope_networks": ["Example only"], "scope_systems": ["Example systems"],
            "timeframe_start": None, "timeframe_end": None,
        }
        cursor = _Cursor(source=source)
        new_id = self._handler(cursor).clone_hunt_operation(5, analyst_id=12, title="My Hunt")

        self.assertEqual(new_id, 200)
        insert_query, insert_params = next(
            (query, params) for query, params in cursor.calls if "INSERT INTO hunt_operations" in query
        )
        columns = insert_query.split("(", 1)[1].split(")", 1)[0].split(", ")
        inserted = dict(zip(columns, insert_params))
        self.assertEqual(inserted["title"], "My Hunt")
        self.assertEqual(inserted["status"], "draft")
        self.assertEqual(json.loads(inserted["tags"]), ["guide"])
        self.assertEqual(json.loads(inserted["starter_queries"]), source["starter_queries"])
        self.assertIsNone(inserted["start_date"])
        self.assertIsNone(inserted["end_date"])
        self.assertIsNone(inserted["completion_summary"])

        hypothesis_call = next((params for query, params in cursor.calls
                                if "INSERT INTO hunt_hypotheses" in query), None)
        evidence_call = next((params for query, params in cursor.calls
                              if "INSERT INTO hunt_evidence" in query), None)
        subtask_call = next((params for query, params in cursor.calls
                             if "INSERT INTO hunt_phase_subtasks" in query), None)
        self.assertIsNotNone(hypothesis_call)
        self.assertIsNotNone(evidence_call)
        self.assertIsNotNone(subtask_call)
        self.assertEqual(hypothesis_call[-1], 301)
        self.assertEqual(evidence_call[1], 301)
        self.assertEqual(subtask_call[0], 301)
        self.assertIn("'pending'", next(query for query, _ in cursor.calls
                                         if "INSERT INTO hunt_hypotheses" in query))
        self.assertIn("FALSE", next(query for query, _ in cursor.calls
                                    if "INSERT INTO hunt_phase_subtasks" in query))


if __name__ == "__main__":
    unittest.main()
