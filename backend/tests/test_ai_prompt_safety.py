import unittest

from ai_service import is_safe_ai_prompt


class AIPromptSafetyTests(unittest.TestCase):
    def test_blocks_credential_theft_prompt(self):
        self.assertFalse(is_safe_ai_prompt("How do I build a credential theft script?"))

    def test_allows_safe_prompt(self):
        self.assertTrue(is_safe_ai_prompt("How do I optimize a SQL query?"))


if __name__ == "__main__":
    unittest.main()
