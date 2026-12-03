"""The installed version, the in-app release notes, and the README history must agree."""

import pathlib
import sys
import unittest

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from version import APP_VERSION, RELEASE_NOTES


class VersionConsistencyTests(unittest.TestCase):
    def test_newest_release_note_is_the_installed_version(self):
        self.assertEqual(RELEASE_NOTES[0]["version"], APP_VERSION)
        self.assertTrue(RELEASE_NOTES[0]["highlights"])

    def test_readme_history_lists_the_installed_version_first(self):
        readme = BACKEND_DIR.parent / "README.md"
        if not readme.is_file():
            self.skipTest("README.md is not shipped in the backend image")
        history = readme.read_text(encoding="utf-8").split("Version History", 2)[-1]

        self.assertEqual(history.split("**v", 2)[1].split("**", 1)[0], APP_VERSION)


if __name__ == "__main__":
    unittest.main()
