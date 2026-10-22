import os
import unittest
from unittest.mock import patch

from database import DatabaseHandler


class DatabaseSecurityTests(unittest.TestCase):
    @patch.dict(os.environ, {
        "DEPLOY_ENV": "production",
        "DATABASE_PASSWORD": "",
        "POSTGRES_PASSWORD": "",
    }, clear=False)
    def test_requires_database_password_in_production(self):
        with self.assertRaises(RuntimeError):
            DatabaseHandler()


if __name__ == "__main__":
    unittest.main()