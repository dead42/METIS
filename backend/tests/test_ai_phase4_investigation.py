"""
Tests for Phase 4 investigation-level AI improvements:

C1 - POST /api/investigations/{id}/ai/rules/suggest: investigation-context-aware
     rule suggestions. Verifies the investigation's IOCs/affected_systems are
     injected into the LLM prompt and that generated rule_content is validated
     for syntax (same _validate_rule_syntax used elsewhere).
C2 - MetisAIAgent.briefing(): auto-discovers and analyzes attached images,
     bounded to MAX_BRIEFING_IMAGE_ANALYSIS, and correctly skips when no
     image attachments exist.
"""

import json
import asyncio
import pathlib
import sys
import unittest
from unittest import mock

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import ai_service  # noqa: E402


class RelatedDataStatusTests(unittest.TestCase):
    def test_failed_empty_and_matched_sources_are_distinguished(self):
        db = mock.Mock()
        for name in ("investigations", "rules", "ipam", "comments", "board", "resources"):
            getattr(db, "contextual_search_" + name).return_value = []
        db.contextual_search_rules.side_effect = RuntimeError("private database detail")
        db.contextual_search_investigations.return_value = [{"id": 42}]
        result = asyncio.run(ai_service.ToolExecutor(db)._tool_get_related_data("192.0.2.1"))
        self.assertEqual(result["source_status"]["investigations"], "matched")
        self.assertEqual(result["source_status"]["rules"], "failed")
        self.assertEqual(result["source_status"]["ipam"], "checked_no_match")
        self.assertEqual(result["source_status"]["elasticsearch"], "not_checked")
        self.assertNotIn("private database detail", json.dumps(result))


# ---------------------------------------------------------------------------
# C1 - /api/investigations/{id}/ai/rules/suggest
# ---------------------------------------------------------------------------

class FakeUser:
    def __init__(self, analyst_id=1, email="analyst@example.com", is_admin=False):
        self.analyst_id = analyst_id
        self.email = email
        self.is_admin = is_admin


class FakeRuleSuggestProvider:
    """LLM provider stub that records the prompt it was called with."""

    def __init__(self, content):
        self.content = content
        self.calls = 0
        self.last_prompt = None

    async def chat(self, model, messages, tools=None, temperature=0.0, **kwargs):
        self.calls += 1
        self.last_prompt = messages[-1]["content"]
        return {"message": {"content": self.content}}


class InvestigationRuleSuggestTests(unittest.IsolatedAsyncioTestCase):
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

    def _investigation(self):
        return {
            "id": 42,
            "title": "Suspicious Beaconing",
            "status": "open",
            "severity": "high",
            "incident_type": "malware",
            "description": "Host observed beaconing to a known C2 domain.",
            "iocs": {"ip_addresses": ["10.1.2.3"], "domains": ["evil.example.com"]},
            "affected_systems": "workstation-17",
            "tags": ["c2", "beaconing"],
        }

    async def test_prompt_includes_investigation_iocs_and_systems(self):
        good_rule = json.dumps({
            "suggestions": [{
                "name": "C2 Beacon Detection",
                "description": "Detects beaconing to evil.example.com",
                "rule_type": "sigma",
                "rule_content": (
                    "title: C2 Beacon\nlogsource:\n  category: dns\n"
                    "detection:\n  selection:\n    query|contains: 'evil.example.com'\n  condition: selection\n"
                ),
            }],
        })
        fake_provider = FakeRuleSuggestProvider(good_rule)
        request = self.app_main.InvestigationRuleSuggestRequest()
        user = FakeUser()

        with mock.patch.object(self.app_main, "get_current_user", return_value=user), \
             mock.patch.object(self.app_main, "enforce_ai_rate_limit", return_value=None), \
             mock.patch.object(self.app_main.db, "get_investigation", return_value=self._investigation()), \
             mock.patch.object(self.app_main.ollama, "health_check", new=mock.AsyncMock(return_value=self._health())), \
             mock.patch("llm_providers.provider_manager") as mock_pm:
            mock_pm.provider = fake_provider
            result = await self.app_main.ai_suggest_rules_for_investigation(42, request, session_token="tok")

        # Prompt must be grounded in the investigation's actual IOCs/systems.
        self.assertIn("10.1.2.3", fake_provider.last_prompt)
        self.assertIn("evil.example.com", fake_provider.last_prompt)
        self.assertIn("workstation-17", fake_provider.last_prompt)

        self.assertEqual(len(result["suggestions"]), 1)
        suggestion = result["suggestions"][0]
        self.assertTrue(suggestion["validation"]["valid"])
        self.assertEqual(suggestion["generated"]["rule_type"], "sigma")

    async def test_suggestion_with_invalid_syntax_is_flagged(self):
        bad_rule = json.dumps({
            "suggestions": [{
                "name": "Broken Rule",
                "description": "d",
                "rule_type": "sigma",
                "rule_content": "title: Broken\n",  # missing logsource/detection
            }],
        })
        fake_provider = FakeRuleSuggestProvider(bad_rule)
        request = self.app_main.InvestigationRuleSuggestRequest()
        user = FakeUser()

        with mock.patch.object(self.app_main, "get_current_user", return_value=user), \
             mock.patch.object(self.app_main, "enforce_ai_rate_limit", return_value=None), \
             mock.patch.object(self.app_main.db, "get_investigation", return_value=self._investigation()), \
             mock.patch.object(self.app_main.ollama, "health_check", new=mock.AsyncMock(return_value=self._health())), \
             mock.patch("llm_providers.provider_manager") as mock_pm:
            mock_pm.provider = fake_provider
            result = await self.app_main.ai_suggest_rules_for_investigation(42, request, session_token="tok")

        suggestion = result["suggestions"][0]
        self.assertFalse(suggestion["validation"]["valid"])
        self.assertTrue(suggestion["validation"]["errors"])

    async def test_unsupported_rule_type_filter_returns_400(self):
        from fastapi import HTTPException
        request = self.app_main.InvestigationRuleSuggestRequest(rule_type="madeup")
        user = FakeUser()

        with mock.patch.object(self.app_main, "get_current_user", return_value=user), \
             mock.patch.object(self.app_main, "enforce_ai_rate_limit", return_value=None), \
             mock.patch.object(self.app_main.db, "get_investigation", return_value=self._investigation()):
            with self.assertRaises(HTTPException) as ctx:
                await self.app_main.ai_suggest_rules_for_investigation(42, request, session_token="tok")
        self.assertEqual(ctx.exception.status_code, 400)

    async def test_investigation_not_found_returns_404(self):
        from fastapi import HTTPException
        request = self.app_main.InvestigationRuleSuggestRequest()
        user = FakeUser()

        with mock.patch.object(self.app_main, "get_current_user", return_value=user), \
             mock.patch.object(self.app_main, "enforce_ai_rate_limit", return_value=None), \
             mock.patch.object(self.app_main.db, "get_investigation", return_value=None):
            with self.assertRaises(HTTPException) as ctx:
                await self.app_main.ai_suggest_rules_for_investigation(999, request, session_token="tok")
        self.assertEqual(ctx.exception.status_code, 404)


# ---------------------------------------------------------------------------
# C2 - MetisAIAgent.briefing() bounded image auto-analysis
# ---------------------------------------------------------------------------

class FakeImagesDB:
    """DB stub with a configurable set of attachments for list/analyze tools."""

    def __init__(self, attachments=None):
        self.attachments = attachments if attachments is not None else []

    def get_attachments(self, investigation_id):
        return self.attachments

    def get_attachment_data(self, attachment_id):
        for att in self.attachments:
            if att["id"] == attachment_id:
                return {**att, "file_data": b"fake-image-bytes"}
        return None


def _final_answer_message(text="Briefing complete."):
    return {"message": {"content": text, "tool_calls": []}}


def _make_image_attachment(att_id):
    return {
        "id": att_id,
        "filename": f"screenshot-{att_id}.png",
        "file_type": "image/png",
        "file_size": 1024,
        "description": "",
        "uploaded_by": "analyst@example.com",
        "created_at": "2026-01-01T00:00:00",
    }


class BriefingImageAnalysisTests(unittest.IsolatedAsyncioTestCase):
    def _investigation_context(self):
        return {
            "id": 1, "title": "Test", "status": "open", "severity": "medium",
            "incident_type": "malware", "description": "desc",
            "iocs": "None provided", "affected_systems": "None provided", "tags": "None",
        }

    async def test_briefing_caps_image_analysis_at_max(self):
        # 7 image attachments present; only MAX_BRIEFING_IMAGE_ANALYSIS (5) should be analyzed.
        attachments = [_make_image_attachment(i) for i in range(1, 8)]
        db = FakeImagesDB(attachments)
        agent = ai_service.MetisAIAgent(db, es_service=None, ds_manager=None)

        progress_messages = []

        async def on_progress(msg):
            progress_messages.append(msg)

        with mock.patch.object(ai_service.ollama, "chat", new=mock.AsyncMock(return_value=_final_answer_message())), \
             mock.patch.object(ai_service.ollama, "vision_analyze", new=mock.AsyncMock(return_value="Analysis text")):
            result = await agent.briefing(
                investigation_context=self._investigation_context(),
                on_progress=on_progress,
            )

        analyze_calls = [t for t in result["tool_calls"] if t["tool"] == "analyze_image"]
        self.assertEqual(len(analyze_calls), ai_service.MAX_BRIEFING_IMAGE_ANALYSIS)

        list_calls = [t for t in result["tool_calls"] if t["tool"] == "list_investigation_images"]
        self.assertEqual(len(list_calls), 1)

        self.assertTrue(any(f"Analyzing {ai_service.MAX_BRIEFING_IMAGE_ANALYSIS} attached image(s)" in m for m in progress_messages))

    async def test_briefing_skips_image_analysis_when_no_images(self):
        db = FakeImagesDB([])  # no attachments at all
        agent = ai_service.MetisAIAgent(db, es_service=None, ds_manager=None)

        progress_messages = []

        async def on_progress(msg):
            progress_messages.append(msg)

        with mock.patch.object(ai_service.ollama, "chat", new=mock.AsyncMock(return_value=_final_answer_message())), \
             mock.patch.object(ai_service.ollama, "vision_analyze", new=mock.AsyncMock(return_value="Analysis text")) as vision_mock:
            result = await agent.briefing(
                investigation_context=self._investigation_context(),
                on_progress=on_progress,
            )

        analyze_calls = [t for t in result["tool_calls"] if t["tool"] == "analyze_image"]
        self.assertEqual(analyze_calls, [])
        vision_mock.assert_not_called()
        self.assertFalse(any("Analyzing" in m and "image" in m for m in progress_messages))

    async def test_briefing_skips_when_only_non_image_attachments(self):
        non_image = {
            "id": 1, "filename": "notes.txt", "file_type": "text/plain",
            "file_size": 10, "description": "", "uploaded_by": "a@example.com",
            "created_at": "2026-01-01T00:00:00",
        }
        db = FakeImagesDB([non_image])
        agent = ai_service.MetisAIAgent(db, es_service=None, ds_manager=None)

        with mock.patch.object(ai_service.ollama, "chat", new=mock.AsyncMock(return_value=_final_answer_message())), \
             mock.patch.object(ai_service.ollama, "vision_analyze", new=mock.AsyncMock(return_value="x")) as vision_mock:
            result = await agent.briefing(investigation_context=self._investigation_context())

        analyze_calls = [t for t in result["tool_calls"] if t["tool"] == "analyze_image"]
        self.assertEqual(analyze_calls, [])
        vision_mock.assert_not_called()


if __name__ == "__main__":
    unittest.main()
