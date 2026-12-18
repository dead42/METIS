"""Workspace route regressions. Import main only with an explicit disposable DB."""
import asyncio
import os
import pathlib
import sys
import unittest
from contextlib import contextmanager
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))


@unittest.skipUnless(
    os.getenv("DATABASE_HOST") == "127.0.0.1"
    and os.getenv("DATABASE_PORT") == "1978"
    and os.getenv("DATABASE_NAME", "").startswith("metis_disposable_")
    and os.getenv("DATABASE_USER") == "postgres"
    and bool(os.getenv("DATABASE_PASSWORD")),
    "explicit local disposable database environment required",
)
class WorkspaceAIRouteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import main
        from fastapi import FastAPI
        from fastapi.testclient import TestClient

        cls.main = main
        app = FastAPI()
        for path, endpoint, methods in (
            ("/api/ai/chat", main.ai_global_chat, ["POST"]),
            ("/api/ai/chat/stream", main.ai_global_chat_stream, ["POST"]),
            ("/api/ai/chat/history", main.get_global_ai_chat_history, ["GET"]),
            ("/api/investigations/{investigation_id}/ai/chat", main.ai_investigation_chat, ["POST"]),
            ("/api/investigations/{investigation_id}/ai/chat/stream", main.ai_investigation_chat_stream, ["POST"]),
            ("/api/investigations/{investigation_id}/ai/chat/history", main.get_investigation_ai_chat_history, ["GET"]),
            ("/api/investigations/{investigation_id}/ai/briefing", main.ai_investigation_briefing, ["POST"]),
            ("/api/investigations/{investigation_id}/ai/briefing/stream", main.ai_investigation_briefing_stream, ["POST"]),
            ("/api/investigations/{investigation_id}/ai/field-draft", main.ai_investigation_field_draft, ["POST"]),
            ("/api/investigations/{investigation_id}/ai/closing-summary", main.ai_draft_closing_summary, ["POST"]),
            ("/api/search/global", main.global_search, ["GET"]),
            ("/api/contextual-suggestions", main.contextual_suggestions, ["GET"]),
        ):
            app.add_api_route(path, endpoint, methods=methods)
        app.dependency_overrides[main.require_auth] = lambda: SimpleNamespace(
            analyst_id=7, email="actor@example.invalid")
        cls.client = TestClient(app)

    def setUp(self):
        self.user = SimpleNamespace(analyst_id=7, email="actor@example.invalid")
        self.agent = mock.MagicMock()
        result = {"response": "synthetic", "tool_calls": [], "model": "synthetic", "duration_ms": 1}
        self.agent.chat = mock.AsyncMock(return_value=result)
        self.agent.resume_pending = mock.AsyncMock(return_value=result)
        self.agent.briefing = mock.AsyncMock(return_value=result)
        self.agent.draft_field = mock.AsyncMock(return_value=result)

        async def stream(**kwargs):
            yield 'event: token\ndata: {"content":"synthetic"}\n\n'
            yield 'event: done\ndata: {"tool_calls":[]}\n\n'

        self.agent.chat_stream = mock.Mock(side_effect=stream)
        self.agent.resume_chat_stream = mock.Mock(side_effect=stream)
        self.history = mock.Mock(return_value=[])
        self.save = mock.Mock(return_value=1)
        self.policy_revision = 1

        @contextmanager
        def transaction(db):
            yield mock.MagicMock()

        @contextmanager
        def locked(db, mission, actor):
            yield frozenset({1}), self.policy_revision

        self.patches = [
            mock.patch.object(self.main, "get_current_user", return_value=self.user),
            mock.patch.object(self.main, "enforce_ai_rate_limit"),
            mock.patch.object(self.main, "get_allowed_ai_write_tools", return_value=set()),
            mock.patch.object(self.main, "get_ai_agent", return_value=self.agent),
            mock.patch.object(self.main.ollama, "health_check", new=mock.AsyncMock(
                return_value={"status": "connected", "provider_config": {"default_model": "synthetic"}})),
            mock.patch.object(self.main, "_workspace_context", side_effect=lambda user, mission:
                              {"id": user.analyst_id, "email": user.email,
                               **({"mission_id": mission} if mission is not None else {})}),
            mock.patch.object(self.main, "_workspace_sources"),
            mock.patch.object(self.main, "_investigation_for_ai",
                              side_effect=lambda user, inv, mission: {"id": inv, "title": "synthetic"}),
            mock.patch.object(self.main, "_recheck_workspace_ai_investigation"),
            mock.patch.object(self.main, "get_workspace_ai_chat_history", self.history),
            mock.patch.object(self.main, "save_workspace_ai_chat_message", self.save),
            mock.patch.object(self.main.db, "save_ai_chat_message", return_value=1),
            mock.patch.object(self.main.db, "get_ai_chat_history", return_value=[]),
            mock.patch("hunt_source_assignments.get_query_source_policy",
                       side_effect=lambda db, mission, actor: (frozenset({1}), self.policy_revision)),
            mock.patch("hunt_source_assignments.locked_query_source_policy", locked),
            mock.patch.object(self.main, "mission_transaction", transaction),
            mock.patch("missions.lock_workspace_hunts"),
        ]
        for patcher in self.patches:
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_initial_and_resume_both_chat_modes_receive_selected_context(self):
        for base in ("/api/ai/chat", "/api/investigations/2/ai/chat"):
            for suffix in ("", "/stream"):
                with self.subTest(path=base + suffix):
                    response = self.client.post(base + suffix + "?mission_id=10", json={"message": "synthetic"})
                    self.assertEqual(response.status_code, 200)
                    handler = self.agent.chat_stream if suffix else self.agent.chat
                    self.assertEqual(handler.call_args.kwargs["user_context"]["mission_id"], 10)
                    context = None if base == "/api/ai/chat" else {"id": 2}
                    response = self.client.post(base + suffix + "?mission_id=10", json={
                        "resume_state": {"investigation_context": context}, "approved": True})
                    self.assertEqual(response.status_code, 200)
                    handler = self.agent.resume_chat_stream if suffix else self.agent.resume_pending
                    self.assertEqual(handler.call_args.kwargs["user_context"]["mission_id"], 10)

    def test_query_body_conflicts_and_wrong_case_fail_closed(self):
        response = self.client.post("/api/ai/chat?mission_id=10",
                                    json={"message": "synthetic", "mission_id": 20})
        self.assertEqual(response.status_code, 422)
        response = self.client.post("/api/investigations/2/ai/chat/stream?mission_id=10",
                                    json={"resume_state": {"investigation_context": {"id": 3}},
                                          "approved": True})
        self.assertEqual(response.status_code, 400)
        self.agent.resume_chat_stream.assert_not_called()

    def test_global_confirmation_context_must_match_chat_route(self):
        for suffix in ("", "/stream"):
            for path, context in (
                ("/api/investigations/2/ai/chat", None),
                ("/api/investigations/2/ai/chat", {"id": 3}),
                ("/api/ai/chat", {"id": 2}),
                ("/api/investigations/1/ai/chat", {"id": True}),
            ):
                with self.subTest(path=path + suffix, context=context):
                    response = self.client.post(path + suffix, json={
                        "resume_state": {"investigation_context": context}, "approved": True})
                    self.assertEqual(response.status_code, 400)
        self.agent.resume_pending.assert_not_awaited()
        self.agent.resume_chat_stream.assert_not_called()
        self.main.db.save_ai_chat_message.assert_not_called()
        self.save.assert_not_called()

    def test_global_confirmation_context_matching_routes_remains_supported(self):
        for path, context in (("/api/ai/chat", None),
                              ("/api/investigations/2/ai/chat", {"id": 2})):
            for suffix in ("", "/stream"):
                with self.subTest(path=path + suffix):
                    response = self.client.post(path + suffix, json={
                        "resume_state": {"investigation_context": context}, "approved": True})
                    self.assertEqual(response.status_code, 200)

    def _install_synthetic_search(self):
        from data_sources_service import DataSourceManager, ElasticsearchDataSource

        manager = DataSourceManager()
        sources = []
        for source_id in (1, 2):
            source = ElasticsearchDataSource(
                source_id, f"source-{source_id}", {}, {},
                ["search", "contextual_suggestions"])
            source._configured = True
            source.search_contextual = mock.AsyncMock(return_value=[
                {"source_id": source_id, "score": source_id}])
            manager._sources[source_id] = source
            sources.append(source)
        policy = {10: frozenset({1}), 20: frozenset({2}), 30: frozenset()}
        self.search_revisions = {10: 1, 20: 1, 30: 1}
        records = {
            10: [{"id": 2, "title": "malware linked", "description": "192.0.2.1 synthetic",
                  "iocs": {"ip_addresses": ["192.0.2.1"]}, "tags": ["malware"]}],
            20: [{"id": 3, "title": "malware native", "description": "192.0.2.2 synthetic",
                  "iocs": {"ip_addresses": ["192.0.2.2"]}, "tags": []}],
            30: [],
        }

        def scoped_cases(**kwargs):
            self.assertEqual(kwargs["analyst_id"], 7)
            items = records[kwargs["mission_id"]]
            return {"items": items, "total": len(items)}

        @contextmanager
        def locked_policy(db, mission, actor):
            yield policy[mission], self.search_revisions[mission]

        patches = [
            mock.patch.object(self.main, "ds_manager", manager),
            mock.patch.object(self.main.db, "get_all_investigations", side_effect=scoped_cases),
            mock.patch("hunt_source_assignments.get_query_source_ids",
                       side_effect=lambda db, mission, actor: policy[mission]),
            mock.patch("hunt_source_assignments.get_query_source_policy",
                       side_effect=lambda db, mission, actor:
                           (policy[mission], self.search_revisions[mission])),
            mock.patch("hunt_source_assignments.locked_query_source_policy", side_effect=locked_policy),
        ]
        for patcher in patches:
            patcher.start()
            self.addCleanup(patcher.stop)
        return sources, policy

    def test_workspace_suggestions_and_search_are_scoped_and_report_unchecked_categories(self):
        sources, _ = self._install_synthetic_search()
        response = self.client.get("/api/contextual-suggestions",
                                   params={"mission_id": 10, "text": "malware 192.0.2.1"})
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual([row["investigation"]["id"] for row in body["investigations"]], [2])
        self.assertEqual([row["source_id"] for row in body["elasticsearch"]], [1])
        self.assertEqual(body["source_status"]["rules"], "not_checked")
        self.assertIn("links", body["workspace_scope"]["unsupported_categories"])
        sources[1].search_contextual.assert_not_awaited()

        response = self.client.get("/api/search/global", params={"mission_id": 20, "q": "malware"})
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual([row["id"] for row in body["investigations"]], [3])
        self.assertEqual([row["source_id"] for row in body["external"]], [2])
        self.assertEqual(body["source_status"]["comments"], "not_checked")
        self.assertIsNone(body["investigations"][0]["comment_count"])

        response = self.client.get("/api/contextual-suggestions",
                                   params={"mission_id": 30, "text": "malware"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["elasticsearch"], [])
        self.assertEqual(response.json()["source_status"]["elasticsearch"], "not_checked")

    def test_workspace_search_policy_failures_and_changes_never_fall_back(self):
        sources, policy = self._install_synthetic_search()

        async def change_policy(**kwargs):
            policy[10] = frozenset({2})
            return [{"source_id": 1, "score": 1}]

        sources[0].search_contextual.side_effect = change_policy
        response = self.client.get("/api/search/global", params={"mission_id": 10, "q": "malware"})
        self.assertEqual(response.status_code, 409)
        sources[1].search_contextual.assert_not_awaited()
        with mock.patch("hunt_source_assignments.get_query_source_ids",
                        side_effect=RuntimeError("synthetic secret")):
            response = self.client.get("/api/contextual-suggestions",
                                       params={"mission_id": 10, "text": "malware"})
        self.assertEqual(response.status_code, 503)
        self.assertNotIn("synthetic secret", response.text)

    def test_workspace_search_rejects_assignment_aba_for_both_routes(self):
        sources, policy = self._install_synthetic_search()

        async def change_and_restore(**kwargs):
            policy[10] = frozenset({2})
            self.search_revisions[10] += 1
            policy[10] = frozenset({1})
            self.search_revisions[10] += 1
            return [{"source_id": 1, "score": 1}]

        sources[0].search_contextual.side_effect = change_and_restore
        for path, key in (("/api/search/global", "q"), ("/api/contextual-suggestions", "text")):
            with self.subTest(path=path):
                response = self.client.get(path, params={"mission_id": 10, key: "malware"})
                self.assertEqual(response.status_code, 409)
                self.assertNotIn("source_id", response.text)

    def test_workspace_search_rechecks_at_response_send(self):
        _, policy = self._install_synthetic_search()
        calls = 0

        def snapshot(db, mission, actor):
            nonlocal calls
            calls += 1
            result = policy[mission], self.search_revisions[mission]
            if calls == 2:
                # Changes after the ordinary recheck, before ASGI starts.
                self.search_revisions[mission] += 2
            return result

        with mock.patch("hunt_source_assignments.get_query_source_policy", side_effect=snapshot):
            response = self.client.get("/api/search/global", params={"mission_id": 10, "q": "malware"})
        self.assertEqual(response.status_code, 409)
        self.assertNotIn("source_id", response.text)

    def test_workspace_policy_lock_spans_response_body_send(self):
        events = []

        @contextmanager
        def locked(db, mission, actor):
            events.append("lock")
            try:
                yield frozenset({1}), 4
            finally:
                events.append("unlock")

        async def send(message):
            events.append(message["type"])

        response = self.main._WorkspacePolicyJSONResponse(
            {"synthetic": True}, self.user, 10, (frozenset({1}), 4))
        with mock.patch("hunt_source_assignments.locked_query_source_policy", side_effect=locked):
            asyncio.run(response({"type": "http"}, None, send))
        self.assertEqual(events, ["lock", "http.response.start", "http.response.body", "unlock"])

    def test_workspace_search_requires_auth_and_marks_truncated_results_unverified(self):
        self._install_synthetic_search()
        with mock.patch.object(self.main, "get_current_user", return_value=None):
            for path, key in (("/api/search/global", "q"), ("/api/contextual-suggestions", "text")):
                response = self.client.get(path, params={"mission_id": 10, key: "malware"})
                self.assertEqual(response.status_code, 401)
        with mock.patch.object(self.main.db, "get_all_investigations",
                               return_value={"items": [], "total": 1001}):
            response = self.client.get("/api/contextual-suggestions",
                                       params={"mission_id": 10, "text": "malware"})
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["workspace_scope"]["investigations_truncated"])
        self.assertEqual(response.json()["source_status"]["investigations"], "unverified_empty")

    def test_workspace_search_database_failure_does_not_query_sources(self):
        sources, _ = self._install_synthetic_search()
        with mock.patch.object(self.main.db, "get_all_investigations",
                               side_effect=RuntimeError("synthetic secret")):
            response = self.client.get("/api/search/global", params={"mission_id": 10, "q": "malware"})
        self.assertEqual(response.status_code, 503)
        self.assertNotIn("synthetic secret", response.text)
        for source in sources:
            source.search_contextual.assert_not_awaited()

    def test_workspace_search_does_not_bypass_contextual_capability(self):
        sources, _ = self._install_synthetic_search()
        sources[0].capabilities = ["search"]
        response = self.client.get("/api/search/global", params={"mission_id": 10, "q": "malware"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["external"], [])
        self.assertEqual(response.json()["source_status"]["external"], "not_checked")
        sources[0].search_contextual.assert_not_awaited()

    def test_global_search_short_query_preserves_existing_shape(self):
        response = self.client.get("/api/search/global", params={"q": "x"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(set(response.json()), {"investigations", "iocs", "systems",
                                                "tags", "comments", "attachments"})

    def test_workspace_history_uses_server_scope_and_not_client_history(self):
        self.history.return_value = [
            {"role": "user", "content": "workspace prior"},
            {"role": "assistant", "content": "workspace answer"},
            {"role": "tool", "content": "not prompt history"},
        ]
        for base, investigation in (("/api/ai/chat", None),
                                    ("/api/investigations/2/ai/chat", 2)):
            for suffix in ("", "/stream"):
                with self.subTest(path=base + suffix):
                    response = self.client.post(base + suffix + "?mission_id=10", json={
                        "message": "new", "conversation_history": [
                            {"role": "user", "content": "client injection"}]})
                    self.assertEqual(response.status_code, 200)
                    handler = self.agent.chat_stream if suffix else self.agent.chat
                    self.assertEqual(handler.call_args.kwargs["conversation_history"], [
                        {"role": "user", "content": "workspace prior"},
                        {"role": "assistant", "content": "workspace answer"},
                    ])
                    self.assertEqual(self.history.call_args.kwargs, {
                        "mission_id": 10, "analyst_id": 7, "investigation_id": investigation,
                        "limit": 20, "offset": 0})

        for path, investigation in (("/api/ai/chat/history", None),
                                    ("/api/investigations/2/ai/chat/history", 2)):
            response = self.client.get(path + "?mission_id=20&limit=2&offset=1")
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json()["messages"], self.history.return_value)
            self.assertEqual(self.history.call_args.kwargs, {
                "mission_id": 20, "analyst_id": 7, "investigation_id": investigation,
                "limit": 2, "offset": 1})

    def test_global_chat_keeps_client_history_and_legacy_storage(self):
        history = [{"role": "user", "content": "global prior"}]
        response = self.client.post("/api/ai/chat", json={"message": "new",
                                                          "conversation_history": history})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.agent.chat.await_args.kwargs["conversation_history"], history)
        self.history.assert_not_called()
        self.save.assert_not_called()
        self.assertEqual(self.main.db.save_ai_chat_message.call_count, 2)

    def test_workspace_resume_saves_only_the_final_assistant_turn(self):
        for path, context, investigation in (
            ("/api/ai/chat", None, None),
            ("/api/investigations/2/ai/chat", {"id": 2}, 2),
        ):
            for suffix in ("", "/stream"):
                with self.subTest(path=path + suffix):
                    self.save.reset_mock()
                    response = self.client.post(path + suffix + "?mission_id=10", json={
                        "resume_state": {"investigation_context": context}, "approved": True})
                    self.assertEqual(response.status_code, 200)
                    self.assertEqual(self.save.call_count, 1)
                    self.assertEqual(self.save.call_args.kwargs["role"], "assistant")
                    self.assertEqual(self.save.call_args.kwargs["analyst_id"], 7)
                    self.assertEqual(self.save.call_args.kwargs["mission_id"], 10)
                    self.assertEqual(self.save.call_args.kwargs["investigation_id"], investigation)

    def test_workspace_history_failure_prevents_generation_or_resume(self):
        self.history.side_effect = RuntimeError("synthetic database failure")
        for path in ("/api/ai/chat", "/api/ai/chat/stream",
                     "/api/investigations/2/ai/chat", "/api/investigations/2/ai/chat/stream"):
            self.assertEqual(self.client.post(path + "?mission_id=10",
                                              json={"message": "new"}).status_code, 503)
        for path in ("/api/ai/chat/history", "/api/investigations/2/ai/chat/history"):
            self.assertEqual(self.client.get(path + "?mission_id=10").status_code, 503)
        response = self.client.post("/api/ai/chat/stream?mission_id=10", json={
            "resume_state": {"investigation_context": None}, "approved": True})
        self.assertEqual(response.status_code, 503)
        self.agent.chat.assert_not_awaited()
        self.agent.chat_stream.assert_not_called()
        self.agent.resume_chat_stream.assert_not_called()

    def test_workspace_history_authorization_failure_is_preserved(self):
        self.history.side_effect = self.main.HTTPException(404, "Investigation not found")
        response = self.client.get("/api/investigations/2/ai/chat/history?mission_id=10")
        self.assertEqual(response.status_code, 404)
        response = self.client.post("/api/investigations/2/ai/chat?mission_id=10",
                                    json={"message": "new"})
        self.assertEqual(response.status_code, 404)
        self.agent.chat.assert_not_awaited()

    def test_workspace_save_failure_never_reports_success(self):
        self.save.side_effect = RuntimeError("synthetic write failure")
        response = self.client.post("/api/ai/chat?mission_id=10", json={"message": "new"})
        self.assertEqual(response.status_code, 503)
        self.agent.chat.assert_not_awaited()
        self.save.side_effect = lambda *a, **kw: (
            1 if kw["role"] == "user" else (_ for _ in ()).throw(RuntimeError("write failed")))
        response = self.client.post("/api/ai/chat?mission_id=10", json={"message": "new"})
        self.assertEqual(response.status_code, 503)
        response = self.client.post("/api/ai/chat/stream?mission_id=10", json={"message": "new"})
        self.assertEqual(response.status_code, 200)
        self.assertIn("event: error", response.text)
        self.assertNotIn("event: done", response.text)

    def test_stream_persists_before_done_and_confirmation_does_not_save_assistant(self):
        observed = []
        self.save.side_effect = lambda *a, **kw: observed.append(("save", kw["content"])) or 1

        async def collect(generator):
            async for chunk in self.main._persist_chat_stream(
                    generator, 2, 7, 10, (frozenset({1}), 1)):
                observed.append(("event", chunk.splitlines()[0]))

        async def done():
            yield 'event: token\ndata: {"content":"one"}\n\n'
            yield 'event: done\ndata: {"tool_calls":[]}\n\n'

        asyncio.run(collect(done()))
        self.assertEqual(observed, [("save", "one"), ("event", "event: token"),
                                    ("event", "event: done")])
        observed.clear()

        async def confirmation():
            yield 'event: confirmation_required\ndata: {}\n\n'

        asyncio.run(collect(confirmation()))
        self.assertEqual(observed, [("event", "event: confirmation_required")])
        observed.clear()

        async def truncated():
            yield 'event: token\ndata: {"content":"partial"}\n\n'

        asyncio.run(collect(truncated()))
        self.assertEqual(observed, [("event", "event: error")])

        observed.clear()

        async def changed_back():
            yield 'event: token\ndata: {"content":"must not leak"}\n\n'
            self.policy_revision = 3
            yield 'event: done\ndata: {"tool_calls":[]}\n\n'

        asyncio.run(collect(changed_back()))
        self.assertEqual(observed, [("event", "event: error")])

    def test_briefing_and_draft_receive_workspace_not_record_origin(self):
        for path in ("/api/investigations/2/ai/briefing", "/api/investigations/2/ai/briefing/stream"):
            self.assertEqual(self.client.post(path + "?mission_id=10").status_code, 200)
            self.assertEqual(self.agent.briefing.await_args.kwargs["user_context"]["mission_id"], 10)
        response = self.client.post("/api/investigations/2/ai/field-draft?mission_id=10",
                                    json={"field_name": "initial_findings"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.agent.draft_field.await_args.kwargs["user_context"]["mission_id"], 10)

    def test_briefing_and_draft_reject_aba_at_delivery(self):
        async def changed(**kwargs):
            self.policy_revision = 3
            return {"response": "must not leak", "tool_calls": [],
                    "model": "synthetic", "duration_ms": 1}

        self.agent.briefing.side_effect = changed
        self.agent.draft_field.side_effect = changed
        for path, body in (
            ("/api/investigations/2/ai/briefing", None),
            ("/api/investigations/2/ai/field-draft", {"field_name": "initial_findings"}),
        ):
            with self.subTest(path=path):
                self.policy_revision = 1
                response = self.client.post(path + "?mission_id=10", json=body)
                self.assertEqual(response.status_code, 409)
                self.assertNotIn("must not leak", response.text)
                self.assertNotIn("search", response.text)

    def test_workspace_briefing_stream_buffers_progress_until_policy_check(self):
        async def changed(**kwargs):
            await kwargs["on_progress"]("must not leak")
            self.policy_revision = 3
            return {"response": "secret result", "tool_calls": [],
                    "model": "synthetic", "duration_ms": 1}

        self.agent.briefing.side_effect = changed
        response = self.client.post("/api/investigations/2/ai/briefing/stream?mission_id=10")
        self.assertIn("event: error", response.text)
        self.assertNotIn("event: status", response.text)
        self.assertNotIn("event: done", response.text)
        self.assertNotIn("must not leak", response.text)
        self.assertNotIn("secret result", response.text)

    def test_briefing_stream_global_stays_incremental_and_workspace_succeeds(self):
        async def briefing(**kwargs):
            await kwargs["on_progress"]("synthetic progress")
            return {"response": "synthetic result", "tool_calls": [],
                    "model": "synthetic", "duration_ms": 1}

        self.agent.briefing.side_effect = briefing
        for suffix in ("", "?mission_id=10"):
            with self.subTest(suffix=suffix):
                response = self.client.post("/api/investigations/2/ai/briefing/stream" + suffix)
                self.assertIn("event: status", response.text)
                self.assertIn("event: done", response.text)
                self.assertLess(response.text.index("event: status"), response.text.index("event: done"))

    def test_workspace_delivery_reauthorizes_investigation(self):
        self.main._recheck_workspace_ai_investigation.side_effect = self.main.HTTPException(
            404, "Investigation not found")
        for path, body in (
            ("/api/investigations/2/ai/briefing", None),
            ("/api/investigations/2/ai/field-draft", {"field_name": "initial_findings"}),
            ("/api/investigations/2/ai/chat", {"message": "synthetic"}),
        ):
            with self.subTest(path=path):
                response = self.client.post(path + "?mission_id=10", json=body)
                self.assertEqual(response.status_code, 404)
                self.assertNotIn('"response"', response.text)
        response = self.client.post("/api/investigations/2/ai/briefing/stream?mission_id=10")
        self.assertIn("event: error", response.text)
        self.assertNotIn("event: done", response.text)

    def test_closing_summary_rechecks_actor_and_case_after_generation(self):
        for status, detail in ((403, "Active account required"), (404, "Investigation not found")):
            with self.subTest(status=status):
                self.main._recheck_workspace_ai_investigation.reset_mock(side_effect=True)

                async def generate(**kwargs):
                    self.main._recheck_workspace_ai_investigation.side_effect = (
                        self.main.HTTPException(status, detail))
                    return {"message": {"content": "synthetic confidential draft"}}

                with mock.patch.object(self.main, "_workspace_investigation",
                                       return_value={"id": 2, "title": "Synthetic"}), \
                     mock.patch.object(self.main.ollama, "chat", side_effect=generate):
                    response = self.client.post(
                        "/api/investigations/2/ai/closing-summary?mission_id=10", json={})
                self.assertEqual(response.status_code, status)
                self.assertNotIn("synthetic confidential draft", response.text)
                args = self.main._recheck_workspace_ai_investigation.call_args.args
                self.assertEqual(args[1:], (10, 7, 2))

    def test_closing_summary_guard_fails_closed_and_does_not_depend_on_sources(self):
        async def generate(**kwargs):
            self.policy_revision = 3
            return {"message": {"content": "synthetic draft"}}

        with mock.patch.object(self.main, "_workspace_investigation",
                               return_value={"id": 2, "title": "Synthetic"}), \
             mock.patch.object(self.main.ollama, "chat", side_effect=generate) as chat, \
             mock.patch("hunt_source_assignments.get_query_source_policy",
                        side_effect=AssertionError("record-only draft must not query policy")) as policy:
            response = self.client.post(
                "/api/investigations/2/ai/closing-summary?mission_id=10", json={})
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json()["draft"], "synthetic draft")
            self.assertIsNone(chat.await_args.kwargs["tools"])
            policy.assert_not_called()
            self.main._recheck_workspace_ai_investigation.side_effect = RuntimeError("synthetic failure")
            response = self.client.post(
                "/api/investigations/2/ai/closing-summary?mission_id=10", json={})
            self.assertEqual(response.status_code, 503)
            self.assertNotIn("synthetic draft", response.text)
            self.assertNotIn("synthetic failure", response.text)

    def test_global_closing_summary_stays_global(self):
        with mock.patch.object(self.main.db, "get_comments", return_value=[]), \
             mock.patch.object(self.main.db, "get_status_history", return_value=[]), \
             mock.patch.object(self.main.ollama, "chat", new=mock.AsyncMock(
                 return_value={"message": {"content": "synthetic draft"}})):
            response = self.client.post("/api/investigations/2/ai/closing-summary", json={})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["draft"], "synthetic draft")
        self.main._recheck_workspace_ai_investigation.assert_not_called()

    def test_closing_summary_guard_keeps_lock_through_body_send(self):
        state = {"locked": False}

        @contextmanager
        def transaction(db):
            state["locked"] = True
            try:
                yield mock.MagicMock()
            finally:
                state["locked"] = False

        async def check():
            response = self.main._WorkspaceAIInvestigationResponse(
                {"draft": "synthetic"}, self.user, 10, 2)
            sent = []

            async def send(message):
                self.assertTrue(state["locked"])
                sent.append(message["type"])

            await response({"type": "http"}, None, send)
            self.assertEqual(sent, ["http.response.start", "http.response.body"])
            self.assertFalse(state["locked"])

        with mock.patch.object(self.main, "mission_transaction", transaction):
            asyncio.run(check())

    def test_confirmed_write_delivery_failure_is_uncertain_without_retry(self):
        async def resumed(**kwargs):
            kwargs["user_context"]["_confirmed_write_tracker"] = {"attempted": True}
            self.policy_revision = 3
            return {"response": "must not leak", "tool_calls": [],
                    "model": "synthetic", "duration_ms": 1}

        self.agent.resume_pending.side_effect = resumed
        response = self.client.post("/api/ai/chat?mission_id=10", json={
            "resume_state": {"investigation_context": None}, "approved": True})
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()["code"], "write_outcome_uncertain")
        self.assertIn("Do not retry", response.json()["detail"])
        self.assertNotIn("must not leak", response.text)
        self.agent.resume_pending.assert_awaited_once()

        async def stream(**kwargs):
            kwargs["user_context"]["_confirmed_write_tracker"] = {"attempted": True}
            self.policy_revision = 3
            yield 'event: token\ndata: {"content":"must not leak"}\n\n'
            yield 'event: done\ndata: {"tool_calls":[]}\n\n'

        self.policy_revision = 1
        self.agent.resume_chat_stream.side_effect = stream
        response = self.client.post("/api/ai/chat/stream?mission_id=10", json={
            "resume_state": {"investigation_context": None}, "approved": True})
        self.assertIn("write_outcome_uncertain", response.text)
        self.assertIn("Do not retry", response.text)
        self.assertNotIn("event: done", response.text)
        self.assertNotIn("must not leak", response.text)
        self.agent.resume_chat_stream.assert_called_once()

    def test_confirmed_write_history_failure_is_uncertain(self):
        async def resumed(**kwargs):
            kwargs["user_context"]["_confirmed_write_tracker"] = {"attempted": True}
            return {"response": "synthetic", "tool_calls": [], "model": "synthetic", "duration_ms": 1}

        self.agent.resume_pending.side_effect = resumed
        self.save.side_effect = RuntimeError("synthetic history failure")
        response = self.client.post("/api/ai/chat?mission_id=10", json={
            "resume_state": {"investigation_context": None}, "approved": True})
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()["code"], "write_outcome_uncertain")

    def test_service_uncertainty_has_machine_readable_response(self):
        self.agent.resume_pending.side_effect = self.main.ConfirmationOutcomeUncertain("synthetic")
        response = self.client.post("/api/ai/chat?mission_id=10", json={
            "resume_state": {"investigation_context": None}, "approved": True})
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()["code"], "write_outcome_uncertain")
        self.assertIn("Do not retry", response.json()["detail"])
        self.agent.resume_pending.assert_awaited_once()

    def test_scope_query_includes_links_and_selected_workspace(self):
        cursor = mock.Mock()
        cursor.fetchone.return_value = {"id": 2, "origin_mission_id": 20}
        with mock.patch.object(self.main, "_workspace_access"):
            result = self.main._workspace_investigation(cursor, 10, 7, 2)
        self.assertEqual(result["origin_mission_id"], 20)
        self.assertIn("mission_investigations", cursor.execute.call_args.args[0])
        self.assertEqual(cursor.execute.call_args.args[1], (2, 10, 10))

    def test_workspace_recheck_rejects_an_inactive_or_removed_account(self):
        cursor = mock.Mock()
        cursor.fetchone.return_value = None
        with self.assertRaises(self.main.HTTPException) as error:
            self.main._workspace_access(cursor, 10, 7)
        self.assertEqual(error.exception.status_code, 403)
        self.assertIn("is_active IS TRUE", cursor.execute.call_args.args[0])
