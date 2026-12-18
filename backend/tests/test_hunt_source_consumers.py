"""Synthetic scoped-manager and AI consumer regressions; no external connections."""

import asyncio
import json
import pathlib
import sys
import unittest
from contextlib import contextmanager
from unittest import mock

BACKEND = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND))
from ai_service import (
    ConfirmationOutcomeUncertain, ConfirmationTokenError, MetisAIAgent, ToolExecutor, make_confirmation_token,
    verify_confirmation_token, _seal_workspace_resume, _reauthorize_workspace_resume,
    _workspace_resume_signature,
)
from data_sources_service import DataSourceManager, ElasticsearchDataSource


class ConsumerTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.manager = DataSourceManager()
        self.sources = []
        for source_id in (1, 2):
            source = ElasticsearchDataSource(
                source_id, f"source-{source_id}", {}, {},
                ["search", "contextual_suggestions", "ai_tools"])
            source._configured = True
            source.search_ip = mock.AsyncMock(return_value={
                "source_id": source_id, "total_hits": 1})
            source.search_contextual = mock.AsyncMock(return_value=[{
                "source_id": source_id, "score": source_id}])
            source.search_flexible = mock.AsyncMock(return_value={
                "total": 1, "hits": [{"source_id": source_id}]})
            source.discover_schema = mock.AsyncMock(return_value=[{
                "name": f"synthetic-{source_id}", "data_type": "alerts", "docs_count": 1}])
            self.manager._sources[source_id] = source
            self.sources.append(source)
        self.db = mock.MagicMock()
        for name in ("investigations", "rules", "ipam", "comments", "board", "resources"):
            getattr(self.db, f"contextual_search_{name}").return_value = []
        self.policy = {10: frozenset({1}), 20: frozenset({2}), 30: frozenset()}
        self.revision = 1
        self.policy_patch = mock.patch(
            "hunt_source_assignments.get_query_source_ids",
            side_effect=lambda db, mission, actor: self.policy[mission])
        self.policy_patch.start()
        self.addCleanup(self.policy_patch.stop)
        patcher = mock.patch("hunt_source_assignments.get_query_source_policy",
                             side_effect=lambda db, mission, actor: (self.policy[mission], self.revision))
        patcher.start()
        self.addCleanup(patcher.stop)

    async def test_external_manager_limits_fanout_and_empty_is_not_global(self):
        scoped = self.manager.for_workspace(self.db, 10, 7)
        result = await scoped.search_all_ip("192.0.2.1", capability="search")
        self.assertEqual([x["source_id"] for x in result["sources"]], [1])
        self.sources[1].search_ip.assert_not_awaited()
        self.assertEqual(await scoped.search_all_contextual(keywords=["synthetic"]),
                         [{"source_id": 1, "score": 1}])
        self.assertEqual([r["_data_source_id"] for r in await scoped.discover_all_schema()], [1])
        self.assertIsNone(scoped.get_source(2))
        empty = self.manager.for_workspace(self.db, 30, 7)
        self.assertEqual((await empty.search_all_ip("192.0.2.1", capability="search"))["sources"], [])
        self.assertEqual(await empty.search_all_contextual(), [])
        with self.assertRaises(ValueError):
            await scoped.search_all_ip("192.0.2.1", capability="search", allowed_source_ids={2})

    async def test_global_unchanged_and_scoped_ai_explicit_source_cannot_bypass(self):
        executor = ToolExecutor(self.db, ds_manager=self.manager)
        result = json.loads(await executor.execute(
            "search_es_index", {"index_pattern": "*", "query": "synthetic"},
            user_context={"id": 7, "mission_id": 10}))
        self.assertEqual(result["hits"], [{"source_id": 1}])
        self.sources[1].search_flexible.assert_not_awaited()
        result = json.loads(await executor.execute(
            "search_es_index", {"index_pattern": "*", "query": "synthetic", "source_id": 2},
            user_context={"id": 7, "mission_id": 10}))
        self.assertFalse(result["available"])
        global_result = json.loads(await executor.execute(
            "search_es_index", {"index_pattern": "*", "query": "synthetic"},
            user_context={"id": 7}))
        self.assertEqual({row["source_id"] for row in global_result["hits"]}, {1, 2})

    async def test_ai_search_discovery_and_concurrent_scopes(self):
        executor = ToolExecutor(self.db, ds_manager=self.manager)
        one, two = await asyncio.gather(*[
            executor.execute("search_es_ip", {"ip_address": "192.0.2.1"},
                             user_context={"id": 7, "mission_id": mission})
            for mission in (10, 20)])
        self.assertEqual(json.loads(one)["sources"][0]["source_id"], 1)
        self.assertEqual(json.loads(two)["sources"][0]["source_id"], 2)
        discovered = json.loads(await executor.execute(
            "discover_es_indices", {}, user_context={"id": 7, "mission_id": 10}))
        self.assertEqual(discovered["total_sources"], 1)
        self.assertEqual(discovered["by_data_type"]["alerts"][0]["source"], "source-1")
        related = json.loads(await executor.execute(
            "get_related_data", {"indicator": "192.0.2.1"},
            user_context={"id": 7, "mission_id": 10}))
        self.assertIn("error", related)
        self.db.contextual_search_investigations.assert_not_called()

    async def test_scoped_ai_disables_legacy_fallback_and_fails_closed(self):
        legacy = mock.MagicMock()
        legacy.is_configured = True
        legacy.search_ip_across_indices = mock.AsyncMock()
        executor = ToolExecutor(self.db, es_service=legacy, ds_manager=self.manager)
        with mock.patch("hunt_source_assignments.get_query_source_ids", side_effect=RuntimeError("secret detail")):
            result = json.loads(await executor.execute(
                "search_es_ip", {"ip_address": "192.0.2.1"},
                user_context={"id": 7, "mission_id": 10}))
        self.assertIn("error", result)
        self.assertNotIn("secret detail", json.dumps(result))
        legacy.search_ip_across_indices.assert_not_awaited()
        self.sources[0].search_ip.assert_not_awaited()
        self.sources[1].search_ip.assert_not_awaited()
        no_manager = ToolExecutor(self.db, es_service=legacy)
        result = json.loads(await no_manager.execute(
            "search_es_ip", {"ip_address": "192.0.2.1"},
            user_context={"id": 7, "mission_id": 10}))
        self.assertIn("error", result)
        legacy.search_ip_across_indices.assert_not_awaited()

    async def test_ai_capability_is_always_required(self):
        self.sources[0].capabilities.remove("ai_tools")
        executor = ToolExecutor(self.db, ds_manager=self.manager)
        result = json.loads(await executor.execute(
            "search_es_ip", {"ip_address": "192.0.2.1"},
            user_context={"id": 7, "mission_id": 10}))
        self.assertFalse(result["available"])
        self.sources[0].search_ip.assert_not_awaited()

    async def test_topology_and_beaconing_use_the_scoped_view(self):
        executor = ToolExecutor(self.db, ds_manager=self.manager)

        async def external_peers(manager, *args, **kwargs):
            return {"peers": [{"country": str(s.source_id)} for s in manager.get_es_sources()]}

        enricher = mock.MagicMock()
        enricher.enrich = mock.AsyncMock(return_value={"is_beaconing": False})
        with mock.patch("ipam_discovery_service.get_external_peers_for_ip", side_effect=external_peers), \
             mock.patch("ipam_discovery_service.BeaconingEnricher", return_value=enricher):
            topology = json.loads(await executor.execute(
                "get_topology_for_ip", {"ip_address": "192.0.2.1"},
                user_context={"id": 7, "mission_id": 10}))
            self.assertEqual(topology["top_countries"], ["1"])
            await executor.execute("get_beaconing_candidates", {"ip_address": "192.0.2.1"},
                                   user_context={"id": 7, "mission_id": 10})
        self.assertEqual(enricher.enrich.await_count, 1)
        self.assertIs(enricher.enrich.await_args.args[1], self.sources[0])

    async def test_confirmation_tokens_bind_workspace_without_changing_global_tokens(self):
        args = {"investigation_id": 1, "comment": "synthetic"}
        with mock.patch("ai_service._get_confirmation_signing_key", return_value=b"synthetic"):
            scoped = make_confirmation_token("add_comment", args, None, 7, 10)
            self.assertTrue(verify_confirmation_token(scoped, "add_comment", args, None, 7, 10))
            self.assertFalse(verify_confirmation_token(scoped, "add_comment", args, None, 7, 20))
            self.assertFalse(verify_confirmation_token(scoped, "add_comment", args, None, 7))
            global_token = make_confirmation_token("add_comment", args, None, 7)
            self.assertTrue(verify_confirmation_token(global_token, "add_comment", args, None, 7))
            self.assertFalse(verify_confirmation_token(global_token, "add_comment", args, None, 7, 10))

    async def test_resume_state_and_source_assignment_are_reauthorized(self):
        context = {"id": 7, "mission_id": 10, "_source_policy_ids": [1], "_source_policy_revision": 1}
        state = {"messages": [{"role": "user", "content": "synthetic"}],
                 "pending_tool_calls": [{"tool": "create_investigation", "arguments": {"title": "Synthetic"}}]}
        with mock.patch("ai_service._get_confirmation_signing_key", return_value=b"synthetic"):
            _seal_workspace_resume(state, context, self.db)
            _reauthorize_workspace_resume(state, dict(context), self.db)
            altered = json.loads(json.dumps(state))
            altered["messages"][0]["content"] = "tampered"
            with self.assertRaises(ConfirmationTokenError):
                _reauthorize_workspace_resume(altered, dict(context), self.db)
            with self.assertRaises(ConfirmationTokenError):
                _reauthorize_workspace_resume(state, {**context, "id": 8}, self.db)
            self.policy[10] = frozenset({2})
            with self.assertRaises(ConfirmationTokenError):
                _reauthorize_workspace_resume(state, dict(context), self.db)
            with self.assertRaises(ConfirmationTokenError):
                _seal_workspace_resume({"messages": []}, context, self.db)

    async def test_source_revocation_blocks_signed_resume_before_write(self):
        agent = MetisAIAgent(self.db)
        agent.tool_executor.execute = mock.AsyncMock(return_value='{"success": true}')
        agent._continue_rounds = mock.AsyncMock(return_value={"response": "synthetic"})
        context = {"id": 7, "mission_id": 10, "_source_policy_ids": [1], "_source_policy_revision": 1}
        args = {"title": "Synthetic"}
        with mock.patch("ai_service._get_confirmation_signing_key", return_value=b"synthetic"):
            state = {"messages": [{"role": "user", "content": "synthetic"}],
                     "pending_tool_calls": [{"tool": "create_investigation", "arguments": args,
                                             "token": make_confirmation_token(
                                                 "create_investigation", args, None, 7, 10)}]}
            _seal_workspace_resume(state, context, self.db)
            self.policy[10] = frozenset()
            with self.assertRaises(ConfirmationTokenError):
                await agent.resume_pending(state, True, {"id": 7, "mission_id": 10})
            events = [event async for event in agent.resume_chat_stream(
                state, True, {"id": 7, "mission_id": 10})]
            self.assertEqual(len(events), 1)
            self.assertIn("event: error", events[0])
        agent.tool_executor.execute.assert_not_awaited()

    async def test_confirmation_rejects_aba_missing_revision_and_post_write_change(self):
        context = {"id": 7, "mission_id": 10, "_source_policy_ids": [1], "_source_policy_revision": 1}
        args = {"title": "Synthetic"}
        agent = MetisAIAgent(self.db)
        agent._continue_rounds = mock.AsyncMock(return_value={"response": "synthetic"})
        agent.tool_executor.execute = mock.AsyncMock(return_value='{"success": true}')

        @contextmanager
        def transaction(db):
            yield mock.MagicMock()

        @contextmanager
        def locked(db, mission, actor):
            yield self.policy[mission], self.revision

        with mock.patch("ai_service._get_confirmation_signing_key", return_value=b"synthetic"), \
             mock.patch("missions.mission_transaction", transaction), \
             mock.patch("missions.lock_workspace_hunts"), \
             mock.patch("hunt_source_assignments.locked_query_source_policy", locked):
            state = {"messages": [{"role": "user", "content": "synthetic"}],
                     "pending_tool_calls": [{"tool": "create_investigation", "arguments": args,
                                             "token": make_confirmation_token(
                                                 "create_investigation", args, None, 7, 10)}]}
            _seal_workspace_resume(state, context, self.db)
            self.revision = 3  # Selection changed away and back.
            with self.assertRaises(ConfirmationTokenError):
                await agent.resume_pending(state, True, {"id": 7, "mission_id": 10})
            agent.tool_executor.execute.assert_not_awaited()
            self.revision = 1
            missing = dict(state)
            missing.pop("workspace_policy_revision")
            missing["workspace_signature"] = _workspace_resume_signature(missing, context)
            with self.assertRaises(ConfirmationTokenError):
                _reauthorize_workspace_resume(missing, dict(context), self.db)

            async def changed_during_write(*args, **kwargs):
                self.revision = 3
                return '{"success": true}'
            agent.tool_executor.execute.side_effect = changed_during_write
            with self.assertRaises(ConfirmationOutcomeUncertain) as error:
                await agent.resume_pending(state, True, {"id": 7, "mission_id": 10})
            self.assertIn("Do not retry", str(error.exception))
            agent._continue_rounds.assert_not_awaited()

            self.revision = 1
            agent.tool_executor.execute.side_effect = None

            async def changed_during_generation(**kwargs):
                self.revision = 3
                return {"response": "must not be returned"}
            agent._continue_rounds.side_effect = changed_during_generation
            with self.assertRaises(ConfirmationOutcomeUncertain) as error:
                await agent.resume_pending(state, True, {"id": 7, "mission_id": 10})
            self.assertIn("Do not retry", str(error.exception))

    async def test_workspace_briefing_and_draft_reject_aba_before_return(self):
        agent = MetisAIAgent(self.db)
        agent.tool_executor.execute = mock.AsyncMock(return_value='{"images": []}')
        agent._execute_read_only_calls = mock.AsyncMock(return_value=["{}"])
        context = {"id": 7, "mission_id": 10}
        investigation = {"title": "Synthetic"}

        for exhausted in (False, True):
            for name in ("briefing", "draft_field"):
                with self.subTest(exhausted=exhausted, name=name):
                    self.revision = 1

                    async def chat(**kwargs):
                        if exhausted and kwargs.get("tools") is not None:
                            return {"message": {"tool_calls": [
                                {"function": {"name": "search_investigations", "arguments": {}}}]}}
                        self.revision = 3  # Same selected IDs, different revision.
                        return {"message": {"content": "must not be returned"}}

                    with mock.patch("ai_service.ollama.chat", side_effect=chat), \
                         mock.patch("ai_service.MAX_TOOL_ROUNDS", 0 if exhausted else 1):
                        with self.assertRaises(ConfirmationTokenError):
                            if name == "briefing":
                                await agent.briefing(investigation, user_context=context)
                            else:
                                await agent.draft_field(investigation, "initial_findings", user_context=context)

    async def test_workspace_stream_reports_uncertain_after_attempt(self):
        agent = MetisAIAgent(self.db)

        async def resumed(state, approved, context, allowed):
            context["_confirmed_write_tracker"]["attempted"] = True
            yield 'event: error\ndata: {"error":"synthetic"}\n\n'

        with mock.patch.object(agent, "_resume_chat_stream_impl", side_effect=resumed):
            events = [event async for event in agent.resume_chat_stream(
                {}, True, {"id": 7, "mission_id": 10})]
        self.assertEqual(len(events), 1)
        self.assertIn("write_outcome_uncertain", events[0])
        self.assertIn("Do not retry", events[0])

    async def test_global_briefing_and_draft_do_not_require_workspace_policy(self):
        agent = MetisAIAgent(self.db)
        with mock.patch("ai_service.ollama.chat", new=mock.AsyncMock(
                return_value={"message": {"content": "synthetic"}})), \
             mock.patch("hunt_source_assignments.get_query_source_policy",
                        side_effect=AssertionError("Global must not read workspace policy")):
            briefing = await agent.briefing({"title": "Synthetic"}, user_context={"id": 7})
            draft = await agent.draft_field(
                {"title": "Synthetic"}, "initial_findings", user_context={"id": 7})
        self.assertEqual(briefing["response"], "synthetic")
        self.assertEqual(draft["response"], "synthetic")

    async def test_alert_search_only_calls_assigned_source(self):
        response = mock.MagicMock()
        response.json.return_value = {"hits": {"total": {"value": 0}, "hits": []}}
        clients = [mock.MagicMock(), mock.MagicMock()]
        for source, client in zip(self.sources, clients):
            client.post = mock.AsyncMock(return_value=response)
            source._get_client = mock.MagicMock(return_value=client)
        executor = ToolExecutor(self.db, ds_manager=self.manager)
        await executor.execute("search_alerts", {"ip_address": "192.0.2.1"},
                               user_context={"id": 7, "mission_id": 10})
        clients[0].post.assert_awaited_once()
        clients[1].post.assert_not_awaited()

    async def test_internal_reads_use_selected_workspace_and_actor(self):
        executor = ToolExecutor(self.db, ds_manager=self.manager)
        self.db.get_all_investigations.side_effect = lambda **kw: {
            "items": [{"id": kw.get("mission_id", 99)}]}
        self.db.get_all_ipam_entries.return_value = {"entries": [{"network": "192.0.2.1"}]}
        self.db.list_intel_requests.return_value = [{"id": 12}]
        self.db.get_intel_request_stats.return_value = {"total": 1}
        for mission in (10, 20):
            context = {"id": 7, "mission_id": mission}
            result = json.loads(await executor.execute("search_investigations", {}, context))
            self.assertEqual(result["investigations"][0]["id"], mission)
            await executor.execute("get_analytics_summary", {}, context)
            await executor.execute("search_ipam", {"search": "synthetic"}, context)
            await executor.execute("search_intel_requests", {}, context)
            self.assertEqual(self.db.get_all_investigations.call_args.kwargs["mission_id"], mission)
            self.assertEqual(self.db.get_all_ipam_entries.call_args.kwargs["analyst_id"], 7)
            self.assertEqual(self.db.list_intel_requests.call_args.kwargs["mission_id"], mission)
            self.assertEqual(self.db.get_intel_request_stats.call_args.kwargs,
                             {"mission_id": mission, "analyst_id": 7})
        global_result = json.loads(await executor.execute("search_investigations", {}, {"id": 7}))
        self.assertEqual(global_result["investigations"][0]["id"], 99)
        self.assertNotIn("mission_id", self.db.get_all_investigations.call_args.kwargs)

    async def test_scoped_create_and_failures_do_not_claim_success(self):
        executor = ToolExecutor(self.db)
        self.db.add_investigation.return_value = 55
        args = {"title": "Synthetic"}
        context = {"id": 7, "email": "actor@example.invalid", "mission_id": 10}
        result = json.loads(await executor.execute("create_investigation", args, context))
        self.assertTrue(result["success"])
        kwargs = self.db.add_investigation.call_args.kwargs
        self.assertEqual((kwargs["origin_mission_id"], kwargs["created_by_id"], kwargs["analyst_id"]),
                         (10, 7, 7))
        self.db.add_investigation.return_value = None
        result = json.loads(await executor.execute("create_investigation", args, context))
        self.assertIn("error", result)
        self.db.add_investigation.side_effect = RuntimeError("private database detail")
        result = json.loads(await executor.execute("create_investigation", args, context))
        self.assertIn("error", result)
        self.assertNotIn("private database detail", json.dumps(result))
        self.db.get_all_investigations.side_effect = RuntimeError("private database detail")
        for tool in ("search_investigations", "get_analytics_summary"):
            result = json.loads(await executor.execute(tool, {}, context))
            self.assertIn("error", result)
            self.assertNotIn("private database detail", json.dumps(result))

    async def test_scoped_default_deny_missing_actor_and_discovery(self):
        executor = ToolExecutor(self.db, ds_manager=self.manager)
        context = {"id": 7, "mission_id": 10}
        for tool, args in (
            ("get_related_data", {"indicator": "192.0.2.1"}),
            ("get_investigation_details", {"investigation_id": 1}),
            ("get_intel_request_details", {"request_id": 1}),
            ("add_comment", {"investigation_id": 1, "comment": "synthetic"}),
            ("update_investigation_status", {"investigation_id": 1, "status": "closed"}),
            ("add_tag", {"investigation_id": 1, "tag": "synthetic"}),
            ("get_beaconing_candidates", {}),
            ("nonexistent", {}),
        ):
            result = json.loads(await executor.execute(tool, args, context))
            self.assertIn("error", result, tool)
        self.db.get_ipam_discoveries.assert_not_called()
        self.db.get_investigation.assert_not_called()
        self.db.add_comment.assert_not_called()
        for context in ({"mission_id": 10}, {"id": True, "mission_id": 10},
                        {"id": 7, "mission_id": True}, {"id": 7, "mission_id": 0}):
            result = json.loads(await executor.execute("search_investigations", {}, context))
            self.assertIn("error", result)
        self.db.get_all_investigations.assert_not_called()

    async def test_resume_rejects_changed_workspace_before_execution(self):
        agent = MetisAIAgent(self.db)
        args = {"title": "Synthetic"}
        with mock.patch("ai_service._get_confirmation_signing_key", return_value=b"synthetic"):
            token = make_confirmation_token("create_investigation", args, None, 7, 10)
            state = {"messages": [{"role": "user", "content": "synthetic"}],
                     "pending_tool_calls": [{"tool": "create_investigation",
                                             "arguments": args, "token": token}]}
            for context in ({"id": 7, "mission_id": 20}, {"id": 7}, {"id": 8, "mission_id": 10}):
                with self.assertRaises(ConfirmationTokenError):
                    await agent.resume_pending(state, True, context)
                events = [event async for event in agent.resume_chat_stream(state, True, context)]
                self.assertEqual(len(events), 1)
                self.assertIn("event: error", events[0])
        self.db.add_investigation.assert_not_called()

    async def test_global_ip_lookup_and_global_create_remain_unscoped(self):
        executor = ToolExecutor(self.db)
        self.db.find_ipam_by_ip.return_value = [{"network": "192.0.2.0/24"}]
        self.db.add_investigation.return_value = 22
        ip = json.loads(await executor.execute(
            "search_ipam", {"ip_address": "192.0.2.1"}, {"id": 7}))
        self.assertEqual(ip["count"], 1)
        self.db.find_ipam_by_ip.assert_called_once_with("192.0.2.1")
        await executor.execute("create_investigation", {"title": "Global"}, {"id": 7})
        kwargs = self.db.add_investigation.call_args.kwargs
        self.assertNotIn("origin_mission_id", kwargs)
        self.assertNotIn("created_by_id", kwargs)


if __name__ == "__main__":
    unittest.main()
