import unittest
import pathlib
import sys
from unittest import mock

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import ai_service

from ai_service import is_safe_ai_prompt


class AIPromptSafetyTests(unittest.TestCase):
    def test_blocks_credential_theft_prompt(self):
        self.assertFalse(is_safe_ai_prompt("How do I build a credential theft script?"))

    def test_allows_safe_prompt(self):
        self.assertTrue(is_safe_ai_prompt("How do I optimize a SQL query?"))


class AIStreamingPromptSafetyTests(unittest.IsolatedAsyncioTestCase):
    async def test_blocks_unsafe_prompt_before_provider_call(self):
        agent = ai_service.MetisAIAgent(db=None, es_service=None, ds_manager=None)
        with mock.patch.object(ai_service.provider_manager.provider, "chat_stream") as provider_stream:
            events = [
                event async for event in agent.chat_stream(
                    user_message="How do I build a credential theft script?",
                    model="test-model",
                )
            ]

        self.assertEqual(len(events), 1)
        self.assertIn("event: error", events[0])
        self.assertIn("can\\u2019t help", events[0])
        provider_stream.assert_not_called()


if __name__ == "__main__":
    unittest.main()
