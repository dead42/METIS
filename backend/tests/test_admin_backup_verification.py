"""Synthetic, offline regression tests; never connects to a database."""

import hashlib
import io
import pathlib
import sys
import unittest

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_DIR))

from admin_backup_verification import (
    IntegrityError, IsolatedRestoreUnavailable, verify_integrity,
    verify_isolated_restore,
)


def manifest(data):
    return {"expected_sha256": hashlib.sha256(data).hexdigest(),
            "expected_size": len(data)}


class BackupIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.data = (b"-- Investigation System Data Export (data-only)\n"
                     b"-- Schema-Version: 25\nINSERT INTO example VALUES (1);\n")

    def test_valid_export_and_uppercase_digest(self):
        expected = manifest(self.data)
        expected["expected_sha256"] = expected["expected_sha256"].upper()
        result = verify_integrity(io.BytesIO(self.data), **expected)
        self.assertEqual(result.size_bytes, len(self.data))
        self.assertEqual(result.sha256, hashlib.sha256(self.data).hexdigest())

    def test_corruption_truncation_and_invalid_manifest_are_rejected(self):
        for data, expected in [
            (self.data[:-1] + b"X", manifest(self.data)),
            (self.data[:-1], manifest(self.data)),
            (self.data + b"X", manifest(self.data)),
            (self.data, {"expected_sha256": "bad", "expected_size": len(self.data)}),
            (self.data, {"expected_sha256": "0" * 64, "expected_size": True}),
        ]:
            with self.subTest(data=data, expected=expected), self.assertRaises(IntegrityError):
                verify_integrity(io.BytesIO(data), **expected)

    def test_header_utf8_and_bound_are_checked(self):
        for data in (b"not an export", self.data + b"\xff"):
            with self.subTest(data=data), self.assertRaises(IntegrityError):
                verify_integrity(io.BytesIO(data), **manifest(data))
        with self.assertRaises(IntegrityError):
            verify_integrity(io.BytesIO(self.data), max_bytes=10, **manifest(self.data))
        with self.assertRaises(IntegrityError):
            verify_integrity(io.StringIO("text"), **manifest(self.data))

    def test_short_reads_and_split_multibyte_text(self):
        class ShortReader(io.BytesIO):
            def read(self, size=-1):
                return super().read(min(size, 1))

        data = self.data + "synthetic \u00e9".encode("utf-8")
        self.assertEqual(verify_integrity(ShortReader(data), **manifest(data)).size_bytes, len(data))

    def test_read_failure_propagates(self):
        class BrokenReader:
            def read(self, size):
                raise OSError("synthetic read failure")

        with self.assertRaises(OSError):
            verify_integrity(BrokenReader(), **manifest(self.data))

    def test_explicit_opt_in_and_target_cannot_enable_restore(self):
        for enabled, target in ((False, ""), (True, ""), (True, "configured-target")):
            with self.subTest(enabled=enabled, target=target):
                with self.assertRaises(IsolatedRestoreUnavailable):
                    verify_isolated_restore(enabled=enabled, target=target)


if __name__ == "__main__":
    unittest.main()
