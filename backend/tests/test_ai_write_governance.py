"""
Tests for AI-integration Phase 1 safety/governance controls:

E1 - Write-tool confirmation gate: a write tool call (add_comment, add_tag,
     update_investigation_status, create_investigation) must pause for
     analyst confirmation instead of executing immediately, and must not
     execute at all if denied.
E2 - Per-user AI rate limiting: requests beyond the configured threshold in
     the sliding window are rejected, and the window resets over time.
E3 - Active-account tool visibility gate: write tools are hidden from
     sessions whose account is not active, mirroring the is_active check
     already enforced at login. (Not role-based — METIS has no role tier
     for these tools beyond is_admin/is_active, and is_admin doesn't apply
     since any authenticated analyst can already do these actions via the
     plain REST API.)

QA-blocker regressions:
CRITICAL - briefing()/draft_field() must never execute a write tool the
     model returns, even though they only offer READ_ONLY_TOOL_DEFINITIONS.
HIGH - resume_state pending write-tool calls must carry a signed token,
     bound to tool/arguments/investigation/user, verified before execution.
"""

import hashlib
import hmac
import pathlib
import sys
import time
import unittest
from unittest import mock

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import ai_service  # noqa: E402


class FakeDB:
    """Minimal DB stub — records write calls so tests can assert non-execution."""

    def __init__(self):
        self.add_comment_calls = []
        self.audit_log_calls = []

    def add_comment(self, investigation_id, analyst, comment, comment_type, analyst_id=None):
        self.add_comment_calls.append({
            "investigation_id": investigation_id,
            "analyst": analyst,
            "comment": comment,
            "comment_type": comment_type,
            "analyst_id": analyst_id,
        })
        return 999

    def add_audit_log(self, **kwargs):
        self.audit_log_calls.append(kwargs)


def _tool_call_message(tool_name, arguments):
    """Build a fake Ollama response message requesting one tool call."""
    return {
        "message": {
            "content": "",
            "tool_calls": [
                {"function": {"name": tool_name, "arguments": arguments}}
            ],
        }
    }


def _final_answer_message(text="Done."):
    return {"message": {"content": text, "tool_calls": []}}


class WriteToolConfirmationGateTests(unittest.IsolatedAsyncioTestCase):
    """E1: write tools must pause for confirmation and only run once approved."""

    def setUp(self):
        self.db = FakeDB()
        self.agent = ai_service.MetisAIAgent(self.db, es_service=None, ds_manager=None)
        self.user_context = {"email": "analyst@example.com", "id": 7}
        self.write_args = {"investigation_id": 1, "comment": "Looks malicious"}

    async def test_write_tool_call_requires_confirmation_and_does_not_execute(self):
        with mock.patch.object(
            ai_service.ollama, "chat",
            new=mock.AsyncMock(return_value=_tool_call_message("add_comment", self.write_args)),
        ):
            result = await self.agent.chat(
                user_message="Add a comment saying this looks malicious",
                user_context=self.user_context,
                allowed_write_tools=set(ai_service.ToolExecutor.WRITE_TOOLS),
            )

        self.assertTrue(result.get("requires_confirmation"))
        self.assertEqual(len(result["pending_actions"]), 1)
        self.assertEqual(result["pending_actions"][0]["tool"], "add_comment")
        self.assertIn("resume_state", result)
        # Nothing must have been written yet.
        self.assertEqual(self.db.add_comment_calls, [])
        pending_audit = [a for a in self.db.audit_log_calls if a.get("action") == "ai_write_pending"]
        self.assertEqual(len(pending_audit), 1)

    async def test_approved_confirmation_executes_exactly_once(self):
        with mock.patch.object(
            ai_service.ollama, "chat",
            new=mock.AsyncMock(return_value=_tool_call_message("add_comment", self.write_args)),
        ):
            paused = await self.agent.chat(
                user_message="Add a comment saying this looks malicious",
                user_context=self.user_context,
                allowed_write_tools=set(ai_service.ToolExecutor.WRITE_TOOLS),
            )

        self.assertEqual(self.db.add_comment_calls, [])

        with mock.patch.object(
            ai_service.ollama, "chat",
            new=mock.AsyncMock(return_value=_final_answer_message("Comment added.")),
        ):
            resumed = await self.agent.resume_pending(
                resume_state=paused["resume_state"],
                approved=True,
                user_context=self.user_context,
                allowed_write_tools=set(ai_service.ToolExecutor.WRITE_TOOLS),
            )

        self.assertNotIn("requires_confirmation", resumed)
        self.assertEqual(len(self.db.add_comment_calls), 1)
        self.assertEqual(self.db.add_comment_calls[0]["investigation_id"], 1)
        approved_audit = [a for a in self.db.audit_log_calls if a.get("action") == "ai_write_approved"]
        self.assertEqual(len(approved_audit), 1)

    async def test_denied_confirmation_never_executes(self):
        with mock.patch.object(
            ai_service.ollama, "chat",
            new=mock.AsyncMock(return_value=_tool_call_message("add_comment", self.write_args)),
        ):
            paused = await self.agent.chat(
                user_message="Add a comment saying this looks malicious",
                user_context=self.user_context,
                allowed_write_tools=set(ai_service.ToolExecutor.WRITE_TOOLS),
            )

        with mock.patch.object(
            ai_service.ollama, "chat",
            new=mock.AsyncMock(return_value=_final_answer_message("Okay, not adding it.")),
        ):
            resumed = await self.agent.resume_pending(
                resume_state=paused["resume_state"],
                approved=False,
                user_context=self.user_context,
                allowed_write_tools=set(ai_service.ToolExecutor.WRITE_TOOLS),
            )

        self.assertNotIn("requires_confirmation", resumed)
        self.assertEqual(self.db.add_comment_calls, [])
        denied_audit = [a for a in self.db.audit_log_calls if a.get("action") == "ai_write_denied"]
        self.assertEqual(len(denied_audit), 1)
        self.assertEqual(denied_audit[0]["details"]["reason"], "denied by analyst")

    async def test_not_permitted_tool_is_skipped_even_if_approved(self):
        """A tool absent from allowed_write_tools must never execute, even with approved=True."""
        with mock.patch.object(
            ai_service.ollama, "chat",
            new=mock.AsyncMock(return_value=_tool_call_message("add_comment", self.write_args)),
        ):
            paused = await self.agent.chat(
                user_message="Add a comment saying this looks malicious",
                user_context=self.user_context,
                allowed_write_tools=set(),  # E3: no write tools permitted for this session
            )

        self.assertTrue(paused.get("requires_confirmation"))

        with mock.patch.object(
            ai_service.ollama, "chat",
            new=mock.AsyncMock(return_value=_final_answer_message("Not permitted.")),
        ):
            resumed = await self.agent.resume_pending(
                resume_state=paused["resume_state"],
                approved=True,
                user_context=self.user_context,
                allowed_write_tools=set(),
            )

        self.assertEqual(self.db.add_comment_calls, [])
        denied_audit = [a for a in self.db.audit_log_calls if a.get("action") == "ai_write_denied"]
        self.assertEqual(len(denied_audit), 1)
        self.assertEqual(denied_audit[0]["details"]["reason"], "not permitted for this account")


class ToolFilteringTests(unittest.TestCase):
    """E3: TOOL_DEFINITIONS filtering hides write tools the session can't use."""

    def setUp(self):
        self.agent = ai_service.MetisAIAgent(FakeDB(), es_service=None, ds_manager=None)

    def _tool_names(self, tools):
        return {t["function"]["name"] for t in tools}

    def test_no_restriction_returns_all_tools(self):
        names = self._tool_names(self.agent._filter_tools(None))
        for write_tool in ai_service.ToolExecutor.WRITE_TOOLS:
            self.assertIn(write_tool, names)

    def test_empty_allowed_set_hides_all_write_tools(self):
        names = self._tool_names(self.agent._filter_tools(set()))
        for write_tool in ai_service.ToolExecutor.WRITE_TOOLS:
            self.assertNotIn(write_tool, names)
        # Read tools remain available.
        self.assertIn("search_investigations", names)

    def test_partial_allowed_set_only_exposes_permitted_write_tools(self):
        names = self._tool_names(self.agent._filter_tools({"add_comment"}))
        self.assertIn("add_comment", names)
        self.assertNotIn("update_investigation_status", names)
        self.assertNotIn("add_tag", names)
        self.assertNotIn("create_investigation", names)


class MainModuleGovernanceTests(unittest.TestCase):
    """E2/E3 helpers defined in main.py."""

    @classmethod
    def setUpClass(cls):
        import main as app_main
        cls.app_main = app_main

    def test_rate_limiter_blocks_after_threshold_and_resets_after_window(self):
        limiter = self.app_main.UserRateLimiter(max_requests=3, window_seconds=5)
        user_id = 123

        for _ in range(3):
            self.assertTrue(limiter.is_allowed(user_id))
        self.assertFalse(limiter.is_allowed(user_id))

        # Simulate the window elapsing.
        with mock.patch("time.time", return_value=__import__("time").time() + 6):
            self.assertTrue(limiter.is_allowed(user_id))

    def test_enforce_ai_rate_limit_raises_429_when_exceeded(self):
        from fastapi import HTTPException
        from auth import SessionData
        from datetime import datetime

        original_limiter = self.app_main.ai_rate_limiter
        self.app_main.ai_rate_limiter = self.app_main.UserRateLimiter(max_requests=1, window_seconds=300)
        try:
            session = SessionData(
                analyst_id=555, analyst_name="Test User", email="test@example.com",
                is_admin=False, must_change_password=False,
                created_at=datetime.now(), last_activity=datetime.now(),
            )
            with mock.patch.object(self.app_main.db, "get_ai_enabled", return_value=True):
                self.app_main.enforce_ai_rate_limit(session)  # first call succeeds
                with self.assertRaises(HTTPException) as ctx:
                    self.app_main.enforce_ai_rate_limit(session)  # second call exceeds
            self.assertEqual(ctx.exception.status_code, 429)
        finally:
            self.app_main.ai_rate_limiter = original_limiter

    def test_global_ai_disable_blocks_generation(self):
        from fastapi import HTTPException
        from auth import SessionData
        from datetime import datetime

        session = SessionData(
            analyst_id=556, analyst_name="Test User", email="test@example.com",
            is_admin=False, must_change_password=False,
            created_at=datetime.now(), last_activity=datetime.now(),
        )
        with mock.patch.object(self.app_main.db, "get_ai_enabled", return_value=False):
            with self.assertRaises(HTTPException) as ctx:
                self.app_main.enforce_ai_rate_limit(session)
        self.assertEqual(ctx.exception.status_code, 503)
        self.assertEqual(ctx.exception.detail, "AI features are disabled.")

    def test_global_ai_setting_failure_fails_closed(self):
        from fastapi import HTTPException

        with mock.patch.object(self.app_main.db, "get_ai_enabled", side_effect=RuntimeError("db unavailable")):
            with self.assertRaises(HTTPException) as ctx:
                self.app_main.enforce_ai_enabled()
        self.assertEqual(ctx.exception.status_code, 503)

    def test_get_allowed_ai_write_tools_hides_writes_for_inactive_account(self):
        from auth import SessionData
        from datetime import datetime

        session = SessionData(
            analyst_id=42, analyst_name="Deactivated User", email="gone@example.com",
            is_admin=False, must_change_password=False,
            created_at=datetime.now(), last_activity=datetime.now(),
        )

        with mock.patch.object(self.app_main.db, "get_analyst_profile", return_value={"is_active": False}):
            allowed = self.app_main.get_allowed_ai_write_tools(session)
        self.assertEqual(allowed, set())

        with mock.patch.object(self.app_main.db, "get_analyst_profile", return_value={"is_active": True}):
            allowed = self.app_main.get_allowed_ai_write_tools(session)
        self.assertEqual(allowed, set(self.app_main.ToolExecutor.WRITE_TOOLS))


class ReadOnlyFlowWriteToolBlockTests(unittest.IsolatedAsyncioTestCase):
    """CRITICAL: briefing()/draft_field() must never execute a write tool
    even if the model hallucinates/returns one, despite offering only
    READ_ONLY_TOOL_DEFINITIONS. The calls list itself must be filtered."""

    def setUp(self):
        self.db = FakeDB()
        self.agent = ai_service.MetisAIAgent(self.db, es_service=None, ds_manager=None)
        self.user_context = {"email": "analyst@example.com", "id": 7}
        self.investigation_context = {
            "id": 1, "title": "Test", "status": "open", "severity": "medium",
            "incident_type": "malware", "description": "desc",
            "iocs": "None provided", "affected_systems": "None provided", "tags": "None",
        }

    async def test_briefing_drops_write_tool_call_returned_by_model(self):
        responses = [
            _tool_call_message("add_comment", {"investigation_id": 1, "comment": "injected via briefing"}),
            _final_answer_message("Briefing complete."),
        ]
        with mock.patch.object(ai_service.ollama, "chat", new=mock.AsyncMock(side_effect=responses)):
            result = await self.agent.briefing(
                investigation_context=self.investigation_context,
                user_context=self.user_context,
            )

        self.assertEqual(self.db.add_comment_calls, [])
        write_result = next(t for t in result["tool_calls"] if t["tool"] == "add_comment")
        self.assertIn("does not support write actions", write_result["result_preview"])

    async def test_draft_field_drops_write_tool_call_returned_by_model(self):
        responses = [
            _tool_call_message("create_investigation", {"title": "Rogue", "severity": "high"}),
            _final_answer_message("Draft complete."),
        ]
        with mock.patch.object(ai_service.ollama, "chat", new=mock.AsyncMock(side_effect=responses)):
            result = await self.agent.draft_field(
                investigation_context=self.investigation_context,
                field_name="initial_findings",
                user_context=self.user_context,
            )

        self.assertEqual(self.db.add_comment_calls, [])  # nothing was ever written
        write_result = next(t for t in result["tool_calls"] if t["tool"] == "create_investigation")
        self.assertIn("does not support write actions", write_result["result_preview"])


class ConfirmationTokenIntegrityTests(unittest.IsolatedAsyncioTestCase):
    """HIGH: resume_state pending write-tool calls must carry a signed,
    context-bound token that is verified before any execution."""

    def setUp(self):
        self.db = FakeDB()
        self.agent = ai_service.MetisAIAgent(self.db, es_service=None, ds_manager=None)
        self.user_context = {"email": "analyst@example.com", "id": 7}
        self.write_args = {"investigation_id": 1, "comment": "Looks malicious"}

    async def _get_paused(self):
        with mock.patch.object(
            ai_service.ollama, "chat",
            new=mock.AsyncMock(return_value=_tool_call_message("add_comment", self.write_args)),
        ):
            return await self.agent.chat(
                user_message="Add a comment saying this looks malicious",
                user_context=self.user_context,
                allowed_write_tools=set(ai_service.ToolExecutor.WRITE_TOOLS),
            )

    async def test_valid_token_executes(self):
        paused = await self._get_paused()
        resume_state = paused["resume_state"]
        self.assertIn("token", resume_state["pending_tool_calls"][0])

        with mock.patch.object(
            ai_service.ollama, "chat",
            new=mock.AsyncMock(return_value=_final_answer_message("Comment added.")),
        ):
            resumed = await self.agent.resume_pending(
                resume_state=resume_state,
                approved=True,
                user_context=self.user_context,
                allowed_write_tools=set(ai_service.ToolExecutor.WRITE_TOOLS),
            )

        self.assertNotIn("requires_confirmation", resumed)
        self.assertEqual(len(self.db.add_comment_calls), 1)

    async def test_tampered_arguments_with_stale_token_rejected(self):
        paused = await self._get_paused()
        resume_state = paused["resume_state"]
        # Attacker swaps in different arguments but keeps the original (now stale) token.
        resume_state["pending_tool_calls"][0]["arguments"] = {
            "investigation_id": 1, "comment": "a totally different, unapproved comment",
        }

        with self.assertRaises(ai_service.ConfirmationTokenError):
            await self.agent.resume_pending(
                resume_state=resume_state,
                approved=True,
                user_context=self.user_context,
                allowed_write_tools=set(ai_service.ToolExecutor.WRITE_TOOLS),
            )
        self.assertEqual(self.db.add_comment_calls, [])

    async def test_expired_token_rejected(self):
        paused = await self._get_paused()
        resume_state = paused["resume_state"]
        entry = resume_state["pending_tool_calls"][0]
        issued_at = int(time.time()) - (ai_service.CONFIRMATION_TOKEN_TTL_SECONDS + 60)
        payload = ai_service._canonical_confirmation_payload(
            entry["tool"], entry["arguments"], None, self.user_context["id"], issued_at,
        )
        sig = hmac.new(ai_service._get_confirmation_signing_key(), payload, hashlib.sha256).hexdigest()
        entry["token"] = f"{issued_at}.{sig}"

        with self.assertRaises(ai_service.ConfirmationTokenError):
            await self.agent.resume_pending(
                resume_state=resume_state,
                approved=True,
                user_context=self.user_context,
                allowed_write_tools=set(ai_service.ToolExecutor.WRITE_TOOLS),
            )
        self.assertEqual(self.db.add_comment_calls, [])

    async def test_missing_token_rejected(self):
        paused = await self._get_paused()
        resume_state = paused["resume_state"]
        del resume_state["pending_tool_calls"][0]["token"]

        with self.assertRaises(ai_service.ConfirmationTokenError):
            await self.agent.resume_pending(
                resume_state=resume_state,
                approved=True,
                user_context=self.user_context,
                allowed_write_tools=set(ai_service.ToolExecutor.WRITE_TOOLS),
            )
        self.assertEqual(self.db.add_comment_calls, [])


if __name__ == "__main__":
    unittest.main()
