"""Tests for offline, empty-only MITRE ATT&CK catalog seeding."""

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

from backend import mitre_seed


class FakeCursor:
    def __init__(self, nonempty_table=None):
        self.nonempty_table = nonempty_table
        self.current_table = None
        self.statements = []

    def execute(self, statement, params=None):
        self.statements.append((statement, params))
        if statement.startswith("SELECT 1 FROM "):
            self.current_table = statement.split()[3]

    def fetchone(self):
        return (1,) if self.current_table == self.nonempty_table else None


def tiny_bundle(version="20.0"):
    return {
        "objects": [
            {"type": "x-mitre-collection", "x_mitre_version": version},
            {
                "type": "x-mitre-tactic",
                "id": "x-mitre-tactic--1",
                "name": "Execution",
                "x_mitre_shortname": "execution",
                "external_references": [{"source_name": "mitre-attack", "external_id": "TA0002"}],
            },
        ]
    }


class PackagedMitreSeedTests(unittest.TestCase):
    def _write_bundle(self, directory, bundle):
        path = pathlib.Path(directory) / "mitre.json.gz"
        with gzip.open(path, "wt", encoding="utf-8") as output:
            json.dump(bundle, output)
        return str(path)

    def test_empty_catalog_parses_fixture_and_inserts_versioned_data(self):
        cursor = FakeCursor()
        inserted = []
        with tempfile.TemporaryDirectory() as directory:
            seed_path = self._write_bundle(directory, tiny_bundle())
            with mock.patch.object(
                mitre_seed.extras,
                "execute_values",
                side_effect=lambda _cursor, statement, rows, **kwargs: inserted.append((statement, list(rows))),
            ), mock.patch.object(mitre_seed, "parse_stix_bundle", return_value={
                "tactics": [{"attack_id": "TA0002", "stix_id": "x-mitre-tactic--1", "name": "Execution", "shortname": "execution"}],
                "techniques": [], "groups": [], "software": [], "mitigations": [],
                "datasources": [], "campaigns": [], "relationships": [], "technique_datasources": [],
            }) as parser:
                total = mitre_seed.seed_packaged_mitre(cursor, seed_path)

        self.assertEqual(total, 1)
        parser.assert_called_once_with(tiny_bundle(), "enterprise-attack")
        self.assertEqual(len(inserted), 1)
        self.assertIn("mitre_tactics", inserted[0][0])
        self.assertEqual(inserted[0][1][0][0], "TA0002")
        self.assertTrue(any("mitre_sync_log" in sql for sql, _ in cursor.statements))

    def test_existing_catalog_is_preserved_without_opening_fixture(self):
        cursor = FakeCursor(nonempty_table="mitre_techniques")
        with mock.patch.object(mitre_seed, "load_packaged_bundle") as load_bundle:
            total = mitre_seed.seed_packaged_mitre(cursor, "missing.gz")

        self.assertEqual(total, 0)
        load_bundle.assert_not_called()
        self.assertEqual(len(cursor.statements), len(mitre_seed.CATALOG_TABLES))

    def test_missing_fixture_fails_explicitly(self):
        with self.assertRaisesRegex(FileNotFoundError, "missing.gz"):
            mitre_seed.load_packaged_bundle("missing.gz")

    def test_invalid_fixture_fails_explicitly(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "bad.json.gz"
            with gzip.open(path, "wt", encoding="utf-8") as output:
                output.write('{"not_objects": []}')
            with self.assertRaisesRegex(ValueError, "valid STIX bundle"):
                mitre_seed.load_packaged_bundle(str(path))


if __name__ == "__main__":
    unittest.main()
