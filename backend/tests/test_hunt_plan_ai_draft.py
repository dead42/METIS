"""Focused tests for the review-only AI Hunt Ops draft endpoint."""

import json
import pathlib
import sys
import unittest
from unittest import mock

import httpx

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))


class FakeUser:
    analyst_id = 7
    email = "analyst@example.com"
    is_admin = False


class FakeHuntPlanProvider:
    def __init__(self, content):
        self.content = content
        self.messages = None
        self.options = None

    async def chat(self, model, messages, **kwargs):
        self.messages = messages
        self.options = kwargs
        return {"message": {"content": self.content}}


class HuntPlanAIDraftTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        import main as app_main
        cls.app_main = app_main

    def _health(self):
        return {
            "status": "connected",
            "models": [{"name": "test-model"}],
            "provider_config": {"default_model": "test-model"},
        }

    def _draft(self, **overrides):
        draft = {
            "title": "Credential access hunt",
            "hunt_type": "threat_focused",
            "priority": "high",
            "mission": "Review credential access evidence",
            "objective": "Identify suspicious credential access",
            "hypothesis": "An actor may have accessed credentials",
            "scope_description": "Untrusted broader scope from model",
            "scope_constraints": "Model-generated constraints",
            "timeframe": "model-invented timeframe",
            "mitre_tactics": ["Credential Access"],
            "mitre_techniques": ["T1003", "T9999"],
            "success_criteria": ["Document supporting or refuting evidence"],
            "data_sources": ["EDR"],
            "known_gaps": [],
            "analytic_methods": "Compare process and authentication activity",
            "starter_queries": [],
            "triage_criteria": "Prioritize confirmed credential access",
            "investigation_procedures": "Review records manually",
            "escalation_criteria": "Escalate validated evidence",
            "phases": [{
                "name": "Review telemetry",
                "description": "Review approved telemetry",
                "instructions": "Analyst review only",
                "acceptance_criteria": "Evidence reviewed",
                "data_sources": ["EDR"],
            }],
            "hypotheses": [{
                "title": "Credential dumping",
                "statement": "Check for credential dumping activity",
                "target_scope": "unapproved-production-network",
                "priority": "primary",
                "phase_index": 0,
            }],
            "assumptions": [],
        }
        draft.update(overrides)
        return draft

    def _context_mocks(self, app_main, *, with_context=True):
        mitre = [{
            "attack_id": "T1003", "name": "OS Credential Dumping",
            "description": "Technique description", "detection": "Detection guidance",
            "platforms": ["Windows"], "tactic_ids": ["TA0006"], "domain": "enterprise-attack",
        }] if with_context else []
        rules = [{"rule": {
            "name": "Credential access rule", "rule_type": "sigma", "status": "draft",
            "severity": "high", "description": "Example rule", "mitre_techniques": ["T1003"],
        }}] if with_context else []
        assets = [{"entry": {
            "id": 3, "network": "10.4.5.6", "system_name": "finance-ws",
            "has_elastic": True, "has_sysmon": False,
        }}] if with_context else []
        return (
            mock.patch.object(app_main.db, "mitre_get_technique", return_value=mitre[0] if with_context else None),
            mock.patch.object(app_main.db, "mitre_search_techniques", return_value=mitre),
            mock.patch.object(app_main.db, "contextual_search_rules", return_value=rules),
            mock.patch.object(app_main.db, "contextual_search_ipam", return_value=assets),
        )

    def _association_draft(self):
        draft = self._draft()
        draft["hypotheses"][0]["adversary_technique"] = "T1003"
        return draft

    async def test_requires_authentication_before_context_or_provider(self):
        from fastapi import HTTPException
        app_main = self.app_main
        request = app_main.HuntPlanGenerateRequest(
            brief="Investigate suspicious credential access",
            authorized_scope="finance-ws.example.com",
        )
        with mock.patch.object(app_main, "get_current_user", return_value=None), \
             mock.patch.object(app_main.ollama, "health_check", new=mock.AsyncMock()) as health:
            with self.assertRaises(HTTPException) as ctx:
                await app_main.generate_hunt_plan_draft(request, session_token=None)
        self.assertEqual(ctx.exception.status_code, 401)
        health.assert_not_awaited()

    async def test_success_uses_context_and_enforces_scope_and_draft_status(self):
        app_main = self.app_main
        request = app_main.HuntPlanGenerateRequest(
            brief="Investigate suspicious credential access T1003",
            authorized_scope="finance-ws.example.com",
            timeframe="2026-06-01 to 2026-06-07",
            constraints="Production-safe queries only",
        )
        provider = FakeHuntPlanProvider(json.dumps(self._draft()))
        patches = self._context_mocks(app_main)
        with mock.patch.object(app_main, "get_current_user", return_value=FakeUser()), \
             mock.patch.object(app_main, "enforce_ai_rate_limit") as rate_limit, \
             mock.patch.object(app_main.ollama, "health_check", new=mock.AsyncMock(return_value=self._health())), \
             mock.patch.object(app_main, "provider_manager") as provider_manager, \
             patches[0], patches[1], patches[2], patches[3]:
            provider_manager.provider = provider
            response = await app_main.generate_hunt_plan_draft(request, session_token="token")

        result = json.loads(response.body)
        self.assertEqual(response.status_code, 200)
        self.assertTrue(result["review_required"])
        self.assertEqual(result["draft"]["status"], "draft")
        self.assertEqual(result["draft"]["scope_description"], request.authorized_scope)
        self.assertEqual(result["draft"]["hypotheses"][0]["target_scope"], request.authorized_scope)
        self.assertEqual(result["draft"]["timeframe"], request.timeframe)
        self.assertEqual(result["draft"]["scope_constraints"], request.constraints)
        self.assertEqual(result["draft"]["timeframe_start"], "2026-06-01")
        self.assertEqual(result["draft"]["timeframe_end"], "2026-06-07")
        self.assertEqual(result["draft"]["mitre_techniques"], ["T1003"])
        self.assertEqual(len(result["metis_context"]["ipam_assets"]), 1)
        self.assertEqual(provider.options["num_predict"], 2600)
        self.assertIn("at most 3 phases", provider.messages[0]["content"])
        rate_limit.assert_called_once_with(mock.ANY)
        self.assertIn("finance-ws.example.com", provider.messages[-1]["content"])
        self.assertIn("Credential access rule", provider.messages[-1]["content"])
        self.assertIn("finance-ws", provider.messages[-1]["content"])

    async def test_technique_recommendations_are_review_only_and_preserve_provenance(self):
        app_main = self.app_main
        request = app_main.HuntPlanGenerateRequest(
            brief="Investigate suspicious credential access T1003",
            authorized_scope="finance-ws.example.com",
        )
        rules = [{"rule": {
            "id": 19, "name": "Credential rule", "rule_type": "sigma", "status": "draft",
            "severity": "high", "mitre_techniques": ["T1003"],
        }}]
        actors = [{"actor": {"id": 31, "name": "Example Group"}, "match_types": [{"type": "mitre", "value": "T1003"}]}]
        provider = FakeHuntPlanProvider(json.dumps(self._association_draft()))
        patches = self._context_mocks(app_main)
        with mock.patch.object(app_main, "get_current_user", return_value=FakeUser()), \
             mock.patch.object(app_main, "enforce_ai_rate_limit"), \
             mock.patch.object(app_main.ollama, "health_check", new=mock.AsyncMock(return_value=self._health())), \
             mock.patch.object(app_main, "provider_manager") as provider_manager, \
             mock.patch.object(app_main.db, "contextual_search_rules", side_effect=[rules, rules]), \
             mock.patch.object(app_main.db, "contextual_search_threat_actors", return_value=actors), \
             patches[0], patches[1], patches[3]:
            provider_manager.provider = provider
            response = await app_main.generate_hunt_plan_draft(request, session_token="token")

        context = json.loads(response.body)["metis_context"]
        self.assertEqual(context["detection_recommendations"][0]["rule_id"], 19)
        self.assertEqual(context["detection_recommendations"][0]["hypothesis_index"], 0)
        self.assertIn("unverified", context["detection_recommendations"][0]["basis"])
        self.assertEqual(context["actor_recommendations"][0]["actor_id"], 31)
        self.assertIn("not treat this as attribution", context["actor_recommendations"][0]["basis"])

    async def test_ipam_candidates_keep_ids_and_do_not_upgrade_subnet_hits(self):
        app_main = self.app_main
        request = app_main.HuntPlanGenerateRequest(
            brief="Investigate activity on 10.4.5.6",
            authorized_scope="10.4.5.6",
        )
        ipam = [
            {"entry": {"id": 3, "network": "10.4.5.6", "system_name": "host-a"},
             "match_types": [{"type": "ip", "value": "10.4.5.6"}]},
            {"entry": {"id": 4, "network": "10.4.5.0/24", "system_name": "subnet-a"},
             "match_types": [{"type": "subnet", "value": "10.4.5.6 → 10.4.5.0/24"}]},
        ]
        provider = FakeHuntPlanProvider(json.dumps(self._draft()))
        patches = self._context_mocks(app_main)
        with mock.patch.object(app_main, "get_current_user", return_value=FakeUser()), \
             mock.patch.object(app_main, "enforce_ai_rate_limit"), \
             mock.patch.object(app_main.ollama, "health_check", new=mock.AsyncMock(return_value=self._health())), \
             mock.patch.object(app_main, "provider_manager") as provider_manager, \
             mock.patch.object(app_main.db, "contextual_search_ipam", return_value=ipam), \
             patches[0], patches[1], patches[2]:
            provider_manager.provider = provider
            response = await app_main.generate_hunt_plan_draft(request, session_token="token")

        assets = json.loads(response.body)["metis_context"]["ipam_assets"]
        self.assertEqual(assets[0]["id"], 3)
        self.assertEqual(assets[0]["match_label"], "exact IP record match; confirm inventory uniqueness")
        self.assertEqual(assets[1]["match_label"], "subnet containment candidate; analyst review required")

    async def test_missing_context_is_reported_as_gaps(self):
        app_main = self.app_main
        request = app_main.HuntPlanGenerateRequest(
            brief="Investigate suspicious credential access",
            authorized_scope="approved internal systems",
            timeframe="last 14 days",
        )
        provider = FakeHuntPlanProvider(json.dumps(self._draft()))
        patches = self._context_mocks(app_main, with_context=False)
        with mock.patch.object(app_main, "get_current_user", return_value=FakeUser()), \
             mock.patch.object(app_main, "enforce_ai_rate_limit"), \
             mock.patch.object(app_main.ollama, "health_check", new=mock.AsyncMock(return_value=self._health())), \
             mock.patch.object(app_main, "provider_manager") as provider_manager, \
             patches[0], patches[1], patches[2], patches[3]:
            provider_manager.provider = provider
            response = await app_main.generate_hunt_plan_draft(request, session_token="token")

        result = json.loads(response.body)
        gaps = result["metis_context"]["context_gaps"]
        self.assertEqual(result["metis_context"]["ipam_assets"], [])
        self.assertTrue(any("No explicit IPAM target" in gap for gap in gaps))
        self.assertTrue(any("ATT&CK" in gap for gap in gaps))
        self.assertTrue(any("detection rules" in gap for gap in gaps))
        self.assertIsNone(result["draft"]["timeframe_start"])
        self.assertIsNone(result["draft"]["timeframe_end"])
        self.assertTrue(any("descriptive" in gap for gap in result["draft"]["known_gaps"]))

    async def test_incomplete_model_output_returns_bad_gateway(self):
        from fastapi import HTTPException
        app_main = self.app_main
        request = app_main.HuntPlanGenerateRequest(
            brief="Investigate suspicious credential access",
            authorized_scope="approved internal systems",
        )
        provider = FakeHuntPlanProvider('{"title":"Missing phases"}')
        patches = self._context_mocks(app_main, with_context=False)
        with mock.patch.object(app_main, "get_current_user", return_value=FakeUser()), \
             mock.patch.object(app_main, "enforce_ai_rate_limit"), \
             mock.patch.object(app_main.ollama, "health_check", new=mock.AsyncMock(return_value=self._health())), \
             mock.patch.object(app_main, "provider_manager") as provider_manager, \
             patches[0], patches[1], patches[2], patches[3]:
            provider_manager.provider = provider
            with self.assertRaises(HTTPException) as ctx:
                await app_main.generate_hunt_plan_draft(request, session_token="token")
        self.assertEqual(ctx.exception.status_code, 502)

    async def test_upstream_gateway_timeout_returns_retryable_detail(self):
        from fastapi import HTTPException
        app_main = self.app_main
        request = app_main.HuntPlanGenerateRequest(
            brief="Investigate suspicious credential access",
            authorized_scope="approved internal systems",
        )
        provider = FakeHuntPlanProvider("")
        upstream_request = httpx.Request("POST", "https://provider.example/v1/chat/completions")
        upstream_response = httpx.Response(504, request=upstream_request)
        provider.chat = mock.AsyncMock(side_effect=httpx.HTTPStatusError(
            "Gateway Timeout", request=upstream_request, response=upstream_response,
        ))
        patches = self._context_mocks(app_main, with_context=False)
        with mock.patch.object(app_main, "get_current_user", return_value=FakeUser()), \
             mock.patch.object(app_main, "enforce_ai_rate_limit"), \
             mock.patch.object(app_main.ollama, "health_check", new=mock.AsyncMock(return_value=self._health())), \
             mock.patch.object(app_main, "provider_manager") as provider_manager, \
             patches[0], patches[1], patches[2], patches[3]:
            provider_manager.provider = provider
            with self.assertRaises(HTTPException) as ctx:
                await app_main.generate_hunt_plan_draft(request, session_token="token")
        self.assertEqual(ctx.exception.status_code, 504)
        self.assertIn("provider timed out", ctx.exception.detail)


if __name__ == "__main__":
    unittest.main()
