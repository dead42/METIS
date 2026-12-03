import pathlib
import sys
import unittest
from types import SimpleNamespace
from unittest import mock

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from fastapi.testclient import TestClient

from database import DatabaseHandler
import main as app_main


class FakeCursor:
    def __init__(self):
        self.queries = []

    def execute(self, query, params):
        self.queries.append((query, params))

    def fetchone(self):
        return {"count": 3}

    def fetchall(self):
        return []

    def close(self):
        pass


class FakeConnection:
    def __init__(self):
        self.cursor_instance = FakeCursor()

    def cursor(self, cursor_factory=None):
        return self.cursor_instance


class InvestigationAnalystFilterTests(unittest.TestCase):
    def test_analyst_filter_is_applied_to_page_and_count_queries(self):
        handler = DatabaseHandler.__new__(DatabaseHandler)
        connection = FakeConnection()
        handler.get_connection = lambda: connection
        handler.return_connection = lambda _connection: None

        result = handler.get_all_investigations(analyst="Alice", limit=2, offset=1)

        self.assertEqual(result, {"items": [], "total": 3, "limit": 2, "offset": 1})
        count_query, count_params = connection.cursor_instance.queries[0]
        page_query, page_params = connection.cursor_instance.queries[1]
        self.assertIn("AND analyst = %s", count_query)
        self.assertIn("AND analyst = %s", page_query)
        self.assertEqual(count_params, ["Alice"])
        self.assertEqual(page_params, ["Alice", 2, 1])

    def test_created_after_is_applied_to_page_and_count_queries(self):
        handler = DatabaseHandler.__new__(DatabaseHandler)
        connection = FakeConnection()
        handler.get_connection = lambda: connection
        handler.return_connection = lambda _connection: None
        cutoff = object()

        handler.get_all_investigations(created_after=cutoff)

        count_query, count_params = connection.cursor_instance.queries[0]
        page_query, page_params = connection.cursor_instance.queries[1]
        self.assertIn("created_at >= %s OR created_at IS NULL", count_query)
        self.assertIn("created_at >= %s OR created_at IS NULL", page_query)
        self.assertEqual(count_params, [cutoff])
        self.assertEqual(page_params, [cutoff])

    def test_field_projection_selects_only_requested_allowlisted_columns(self):
        handler = DatabaseHandler.__new__(DatabaseHandler)
        connection = FakeConnection()
        handler.get_connection = lambda: connection
        handler.return_connection = lambda _connection: None

        handler.get_all_investigations(fields=('id', 'title'))

        query, _params = connection.cursor_instance.queries[1]
        self.assertTrue(query.startswith('SELECT id, title FROM investigations'))

    def test_field_projection_rejects_unsupported_columns(self):
        handler = DatabaseHandler.__new__(DatabaseHandler)
        handler.get_connection = mock.Mock(side_effect=AssertionError('must validate before connecting'))

        with self.assertRaisesRegex(ValueError, 'supported investigation columns'):
            handler.get_all_investigations(fields=('id; DROP TABLE investigations',))

    def test_route_forwards_analyst_filter_and_preserves_pagination_shape(self):
        client = TestClient(app_main.app)
        session = SimpleNamespace(must_change_password=False)
        with mock.patch.object(app_main.Session, "get_session", return_value=session), \
             mock.patch.object(app_main.db, "get_all_investigations", return_value={
                 "items": [{"id": 7, "analyst": "Alice"}],
                 "total": 1,
                 "limit": 10,
                 "offset": 0,
             }) as get_investigations:
            response = client.get(
                "/api/investigations?analyst=Alice&limit=10&offset=0",
                cookies={"session_token": "test-token"},
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["total"], 1)
        self.assertEqual(len(response.json()["items"]), 1)
        self.assertEqual(get_investigations.call_args.kwargs["analyst"], "Alice")


class AttachmentCountQueryTests(unittest.TestCase):
    def test_attachment_counts_use_grouped_count_query(self):
        handler = DatabaseHandler.__new__(DatabaseHandler)
        connection = FakeConnection()
        connection.cursor_instance.fetchall = lambda: [(10, 2), (12, 1)]
        handler.get_connection = lambda: connection
        handler.return_connection = lambda _connection: None

        counts = handler.get_attachment_counts([10, 11, 12])

        self.assertEqual(counts, {10: 2, 11: 0, 12: 1})
        query, params = connection.cursor_instance.queries[0]
        self.assertIn("COUNT(*)", query)
        self.assertIn("GROUP BY investigation_id", query)
        self.assertEqual(params, [10, 11, 12])

    def test_scoped_graph_batch_queries_short_circuit_empty_ids(self):
        handler = DatabaseHandler.__new__(DatabaseHandler)
        handler.get_connection = mock.Mock(side_effect=AssertionError("must not connect"))

        self.assertEqual(handler.get_all_comments_grouped([]), {})
        self.assertEqual(handler.get_all_attachments_grouped([]), {})

    def test_scoped_graph_batch_query_filters_by_ids(self):
        handler = DatabaseHandler.__new__(DatabaseHandler)
        connection = FakeConnection()
        handler.get_connection = lambda: connection
        handler.return_connection = lambda _connection: None

        handler.get_all_comments_grouped([4, 9])

        query, params = connection.cursor_instance.queries[0]
        self.assertIn("WHERE investigation_id IN (%s,%s)", query)
        self.assertEqual(params, [4, 9])

    def test_scoped_attachment_batch_query_filters_by_ids(self):
        handler = DatabaseHandler.__new__(DatabaseHandler)
        connection = FakeConnection()
        handler.get_connection = lambda: connection
        handler.return_connection = lambda _connection: None

        handler.get_all_attachments_grouped([5])

        query, params = connection.cursor_instance.queries[0]
        self.assertIn("WHERE investigation_id IN (%s)", query)
        self.assertEqual(params, [5])


class AnalyticsSummaryTests(unittest.TestCase):
    def test_analytics_passes_date_cutoff_and_uses_grouped_counts(self):
        client = TestClient(app_main.app)
        session = SimpleNamespace(must_change_password=False)
        investigations = [{
            "id": 1, "created_at": "2026-01-01T00:00:00", "updated_at": None,
            "status": "Open", "severity": "High", "incident_type": "Malware",
            "analyst": "Alice",
        }]
        with mock.patch.object(app_main.Session, "get_session", return_value=session), \
             mock.patch.object(app_main.db, "get_all_investigations", return_value=investigations) as get_investigations, \
             mock.patch.object(app_main.db, "get_comment_counts", return_value={1: 2}) as comments, \
             mock.patch.object(app_main.db, "get_attachment_counts", return_value={1: 3}) as attachments, \
             mock.patch.object(app_main.db, "get_assignment_metrics", return_value={}):
            response = client.get("/api/analytics/summary?days=30", cookies={"session_token": "test-token"})

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["total_comments"], 2)
        self.assertEqual(response.json()["total_attachments"], 3)
        self.assertIsNotNone(get_investigations.call_args.kwargs["created_after"])
        self.assertEqual(
            get_investigations.call_args.kwargs["fields"],
            ('id', 'created_at', 'updated_at', 'status', 'severity', 'incident_type', 'analyst', 'title'),
        )
        comments.assert_called_once_with([1])
        attachments.assert_called_once_with([1])


class DashboardSummaryTests(unittest.TestCase):
    def test_dashboard_summary_requests_only_fields_used_by_aggregations(self):
        client = TestClient(app_main.app)
        investigation = {
            'id': 12,
            'created_at': '2026-10-28T00:00:00',
            'updated_at': '2026-10-28T01:00:00',
            'status': 'Open',
            'severity': 'High',
            'title': 'Example investigation',
            'analyst': 'Alice',
        }
        session = SimpleNamespace(must_change_password=False)
        with (
            mock.patch.object(app_main.Session, 'get_session', return_value=session),
            mock.patch.object(app_main, 'get_current_user', return_value=SimpleNamespace()),
            mock.patch.object(app_main.db, 'get_all_investigations', return_value=[investigation]) as get_investigations,
        ):
            response = client.get('/api/dashboard/summary', cookies={'session_token': 'test-token'})

        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body['total'], 1)
        self.assertEqual(body['open'], 1)
        self.assertEqual(body['by_severity'], {'High': 1})
        self.assertEqual(body['analyst_workload'], {'Alice': 1})
        self.assertIn('trend_data', body)
        self.assertEqual(
            get_investigations.call_args.kwargs['fields'],
            ('id', 'created_at', 'updated_at', 'status', 'severity', 'title', 'analyst'),
        )


class KnowledgeGraphProjectionTests(unittest.TestCase):
    def test_knowledge_graph_requests_fields_used_for_investigation_nodes(self):
        client = TestClient(app_main.app)
        session = SimpleNamespace(must_change_password=False)
        investigation = {
            'id': 21,
            'created_at': '2026-10-28T00:00:00',
            'status': 'Open',
            'severity': 'High',
            'analyst': 'Alice',
            'iocs': {},
            'tags': [],
            'affected_systems': '',
            'title': 'Graph investigation',
            'description': 'Investigation summary',
            'incident_type': 'Malware',
            'mitre_techniques': [],
        }
        with (
            mock.patch.object(app_main.Session, 'get_session', return_value=session),
            mock.patch.object(app_main.db, 'get_all_investigations', return_value=[investigation]) as get_investigations,
            mock.patch.object(app_main.db, 'get_all_comments_grouped', return_value={}),
            mock.patch.object(app_main.db, 'get_all_attachments_grouped', return_value={}),
        ):
            response = client.get(
                '/api/knowledge-graph?include_types=investigation',
                cookies={'session_token': 'test-token'},
            )

        self.assertEqual(response.status_code, 200)
        self.assertIn('nodes', response.json())
        self.assertEqual(
            get_investigations.call_args.kwargs['fields'],
            (
                'id', 'created_at', 'status', 'severity', 'analyst', 'iocs', 'tags',
                'affected_systems', 'title', 'description', 'incident_type', 'mitre_techniques',
            ),
        )


if __name__ == "__main__":
    unittest.main()
