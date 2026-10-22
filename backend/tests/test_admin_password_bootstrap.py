import os
import unittest
from unittest.mock import patch

from database import resolve_initial_admin_password


class InitialAdminPasswordTests(unittest.TestCase):
    @patch.dict(os.environ, {"ADMIN_PASSWORD": "operator-selected-secret"}, clear=False)
    def test_uses_configured_password(self):
        password, was_generated = resolve_initial_admin_password()

        self.assertEqual(password, "operator-selected-secret")
        self.assertFalse(was_generated)

    def test_generates_fresh_secret_when_unconfigured(self):
        with patch.dict(os.environ, {"ADMIN_PASSWORD": ""}, clear=False):
            first, first_generated = resolve_initial_admin_password()
            second, second_generated = resolve_initial_admin_password()

        self.assertTrue(first_generated)
        self.assertTrue(second_generated)
        self.assertNotEqual(first, second)
        self.assertGreaterEqual(len(first), 20)
        self.assertGreaterEqual(len(second), 20)


if __name__ == "__main__":
    unittest.main()