"""Tests for the portable, fresh-install detection rule catalog."""

import gzip
import json
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import security_rule_seed


class FakeCursor:
    def __init__(self, has_rules=False):
        self.has_rules = has_rules
        self.statements = []

    def execute(self, statement):
        self.statements.append(statement)

    def fetchone(self):
        return (1,) if self.has_rules else None


class PackagedRuleSeedTests(unittest.TestCase):
    def _write_seed(self, directory, rows):
        path = pathlib.Path(directory) / "rules.jsonl.gz"
        with gzip.open(path, "wt", encoding="utf-8") as output:
            for row in rows:
                output.write(json.dumps(row) + "\n")
        return str(path)

    def test_empty_catalog_inserts_all_rules_without_source_ids(self):
        rows = [
            {
                "name": "Rule A",
                "rule_type": "sigma",
                "rule_content": "title: Rule A",
                "author": "Local Analyst",
                "tags": ["test"],
            },
            {
                "name": "Rule B",
                "rule_type": "yara",
                "rule_content": "rule B { condition: true }",
            },
        ]
        cursor = FakeCursor()
        inserted_batches = []
        with tempfile.TemporaryDirectory() as directory:
            seed_path = self._write_seed(directory, rows)
            with mock.patch.object(
                security_rule_seed.extras,
                "execute_values",
                side_effect=lambda _cursor, statement, values, **_kwargs: inserted_batches.append((statement, list(values))),
            ):
                inserted = security_rule_seed.seed_packaged_rules(cursor, seed_path)

        self.assertEqual(inserted, 2)
        self.assertEqual(len(inserted_batches), 1)
        statement, values = inserted_batches[0]
        self.assertIn("ON CONFLICT (name, rule_type) DO NOTHING", statement)
        self.assertEqual(len(values), 2)
        self.assertNotIn("id", security_rule_seed.RULE_FIELDS)
        self.assertNotIn("author_id", security_rule_seed.RULE_FIELDS)
        author_index = security_rule_seed.RULE_FIELDS.index("author")
        self.assertEqual(values[0][author_index], "Local Analyst")

    def test_existing_catalog_is_not_modified_or_overwritten(self):
        cursor = FakeCursor(has_rules=True)
        with mock.patch.object(security_rule_seed.extras, "execute_values") as execute_values:
            inserted = security_rule_seed.seed_packaged_rules(cursor, "does-not-need-to-exist.gz")

        self.assertEqual(inserted, 0)
        execute_values.assert_not_called()
        self.assertEqual(len(cursor.statements), 1)

    def test_invalid_rule_fails_with_line_number(self):
        cursor = FakeCursor()
        with tempfile.TemporaryDirectory() as directory:
            seed_path = self._write_seed(directory, [{"name": "Incomplete"}])
            with self.assertRaisesRegex(ValueError, "line 1"):
                security_rule_seed.seed_packaged_rules(cursor, seed_path)


if __name__ == "__main__":
    unittest.main()
