"""Regression tests for AI provider QA fixes:

1. Failed provider switch must not be persisted to the DB (main.py endpoint).
2. Empty external-provider environment values leave AI unconfigured rather
    than selecting an implicit local provider or model.
3. ai_provider_config.api_key_encrypted is actually encrypted at rest and
   round-trips through DatabaseHandler.save/get_ai_provider_config.
"""

import importlib
import os
import pathlib
import sys
import unittest
import uuid
from unittest import mock

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))


class ExternalProviderConfigurationTests(unittest.TestCase):
    """No provider/model is implied; explicitly configured private endpoints work."""

    def test_missing_configuration_leaves_provider_unconfigured(self):
        env_keys = ("LLM_PROVIDER", "LLM_API_BASE_URL", "LLM_API_KEY", "LLM_MODEL")
        with mock.patch.dict(os.environ, {key: "" for key in env_keys}, clear=False):
            import llm_providers
            mod = importlib.reload(llm_providers)
            manager = mod.LLMProviderManager()
            manager._init_from_env()

            self.assertEqual(mod.LLM_API_BASE_URL, "")
            self.assertEqual(mod.LLM_MODEL, "")
            self.assertIsNone(manager._provider)
            self.assertEqual(manager.get_config()["provider"], "unconfigured")
            self.assertNotIn("ollama", mod.PROVIDER_REGISTRY)

        import llm_providers
        importlib.reload(llm_providers)

    def test_explicit_local_openai_compatible_endpoint_is_allowed(self):
        import asyncio
        import llm_providers

        manager = llm_providers.LLMProviderManager()
        with mock.patch.object(
            llm_providers.OpenAIProvider,
            "health_check",
            new=mock.AsyncMock(return_value={"status": "connected", "provider": "openai"}),
        ):
            result = asyncio.run(self._run_switch(manager))

        self.assertEqual(result["status"], "connected")
        self.assertEqual(manager.get_config()["base_url"], "http://127.0.0.1:8080/v1")
        self.assertEqual(manager.get_config()["default_model"], "private-model")

    async def _run_switch(self, manager):
        return await manager.switch_provider(
            provider_type="openai",
            base_url="http://127.0.0.1:8080/v1",
            model="private-model",
        )

    def test_legacy_ollama_configuration_is_ignored_without_rewrite(self):
        import asyncio
        import llm_providers

        manager = llm_providers.LLMProviderManager()
        asyncio.run(manager.load_from_db({
            "provider": "ollama",
            "base_url": "http://localhost:11434",
            "default_model": "legacy-model",
        }))

        self.assertIsNone(manager._provider)
        self.assertEqual(manager.get_config()["provider"], "unconfigured")


class SwitchProviderFailureTests(unittest.IsolatedAsyncioTestCase):
    """switch_provider must keep the previous provider active on failure."""

    async def test_failed_switch_keeps_previous_provider(self):
        import llm_providers

        manager = llm_providers.LLMProviderManager()
        manager._init_from_env()
        original_provider = manager._provider
        original_name = manager._provider_name

        async def failing_health_check(self):
            return {"status": "error", "error": "connection refused"}

        with mock.patch.object(
            llm_providers.OpenAIProvider, "health_check", failing_health_check
        ):
            result = await manager.switch_provider(
                provider_type="openai", base_url="http://unreachable/v1", model="test-model"
            )

        self.assertEqual(result.get("status"), "error")
        self.assertIs(manager._provider, original_provider)
        self.assertEqual(manager._provider_name, original_name)

    async def test_failed_switch_with_no_prior_provider_stays_unconfigured(self):
        import llm_providers

        manager = llm_providers.LLMProviderManager()
        self.assertIsNone(manager._provider)

        async def failing_health_check(self):
            return {"status": "error", "error": "connection refused"}

        with mock.patch.object(
            llm_providers.OpenAIProvider, "health_check", failing_health_check
        ):
            result = await manager.switch_provider(
                provider_type="openai", base_url="http://unreachable/v1", model="test-model"
            )

        self.assertEqual(result.get("status"), "error")
        self.assertIsNone(manager._provider)
        self.assertEqual(manager._provider_name, "")


class AIHealthCacheTests(unittest.TestCase):
    def test_invalidate_ai_health_cache_clears_cached_provider_state(self):
        import ai_service

        ai_service._health_cache = {"status": "connected", "provider_config": {"default_model": "old-model"}}
        ai_service._health_cache_ts = 123.0

        ai_service.invalidate_ai_health_cache()

        self.assertEqual(ai_service._health_cache, {})
        self.assertEqual(ai_service._health_cache_ts, 0.0)


class AIProviderConfigEncryptionTests(unittest.TestCase):
    """API key must be stored encrypted and round-trip through the DB."""

    @classmethod
    def setUpClass(cls):
        from database import DatabaseHandler
        cls.db = DatabaseHandler()
        try:
            conn = cls.db.get_connection()
            cls.db.return_connection(conn)
        except Exception as exc:
            raise unittest.SkipTest(f"PostgreSQL is unavailable: {exc}") from exc

    def setUp(self):
        # Snapshot the current single-row config so we can restore it —
        # ai_provider_config is a singleton table.
        self._original_config = self.db.get_ai_provider_config()

    def tearDown(self):
        if self._original_config:
            self.db.save_ai_provider_config(
                provider=self._original_config.get("provider") or "",
                base_url=self._original_config.get("base_url") or "",
                api_key=self._original_config.get("api_key_encrypted") or "",
                default_model=self._original_config.get("default_model") or "",
                updated_by=self._original_config.get("updated_by"),
            )

    def test_api_key_is_encrypted_at_rest_and_round_trips(self):
        plaintext_key = f"sk-test-{uuid.uuid4().hex}"
        ok = self.db.save_ai_provider_config(
            provider="openai",
            base_url="https://api.openai.com/v1",
            api_key=plaintext_key,
            default_model="gpt-4o-mini",
            updated_by="ai-provider-fix-test",
        )
        self.assertTrue(ok)

        conn = self.db.get_connection()
        try:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT api_key_encrypted FROM ai_provider_config ORDER BY id LIMIT 1"
            )
            stored_raw = cursor.fetchone()[0]
        finally:
            self.db.return_connection(conn)

        # The raw column value must not equal the plaintext key.
        self.assertNotEqual(stored_raw, plaintext_key)

        restored = self.db.get_ai_provider_config()
        self.assertEqual(restored.get("api_key_encrypted"), plaintext_key)

    def test_legacy_plaintext_value_is_still_readable(self):
        # Simulate a pre-fix row written with a plaintext key.
        legacy_plaintext = f"legacy-plain-{uuid.uuid4().hex}"
        conn = self.db.get_connection()
        try:
            cursor = conn.cursor()
            cursor.execute("SELECT id FROM ai_provider_config LIMIT 1")
            row = cursor.fetchone()
            if row:
                cursor.execute(
                    "UPDATE ai_provider_config SET api_key_encrypted = %s WHERE id = %s",
                    (legacy_plaintext, row[0]),
                )
            else:
                cursor.execute(
                    "INSERT INTO ai_provider_config (provider, base_url, api_key_encrypted, default_model) "
                    "VALUES (%s, %s, %s, %s)",
                    ("openai", "https://api.openai.com/v1", legacy_plaintext, "gpt-4o-mini"),
                )
            conn.commit()
        finally:
            self.db.return_connection(conn)

        restored = self.db.get_ai_provider_config()
        self.assertEqual(restored.get("api_key_encrypted"), legacy_plaintext)


if __name__ == "__main__":
    unittest.main()
