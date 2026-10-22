"""Integration tests for the IPAM credential vault.

Runs against the real database inside the backend container. The critical
guarantee under test: secret material is encrypted at rest and is never present
in any read path except resolve_credential_secret().
"""

import pathlib
import sys
import unittest
import uuid

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from database import DatabaseHandler, decrypt_token

SECRET_KEYS = {"secret", "extra_secret", "secret_encrypted", "extra_encrypted", "password"}


class CredentialVaultTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.db = DatabaseHandler()
        cls.suffix = uuid.uuid4().hex[:8]
        cls.created_credentials = []
        cls.entry_id = cls._ensure_entry(cls)

    @classmethod
    def tearDownClass(cls):
        for cred_id in cls.created_credentials:
            cls.db.delete_ipam_credential(cred_id)
        if getattr(cls, "_created_entry", False) and cls.entry_id:
            cls.db.delete_ipam_entry(cls.entry_id)

    def _ensure_entry(cls):
        """Reuse any existing IPAM host, else create a scratch one."""
        entries = cls.db.get_all_ipam_entries_basic() or []
        for entry in entries:
            net = entry.get("network") or ""
            if net and "/" not in net:
                cls._created_entry = False
                return entry["id"]
        cls._created_entry = True
        return cls.db.create_ipam_entry(
            network="192.0.2.77",
            network_location=f"vault-test-{cls.suffix}",
            system_name="vault-test-host",
            analyst_name="vault-test",
        )

    def _new_credential(self, **overrides):
        name = overrides.pop("name", f"test-cred-{self.suffix}-{uuid.uuid4().hex[:6]}")
        cred_id = self.db.create_ipam_credential(
            name=name,
            cred_type=overrides.pop("cred_type", "ssh_password"),
            username=overrides.pop("username", "netadmin"),
            secret=overrides.pop("secret", "sup3r-s3cret-pw"),
            extra_secret=overrides.pop("extra_secret", None),
            description=overrides.pop("description", "integration test credential"),
            metadata=overrides.pop("metadata", {"port": 22}),
            created_by="vault-test",
        )
        self.assertIsNotNone(cred_id, "credential creation returned None")
        self.created_credentials.append(cred_id)
        return cred_id, name

    def test_secret_is_encrypted_at_rest(self):
        plaintext = "n0t-in-the-clear"
        cred_id, _ = self._new_credential(secret=plaintext)

        conn = self.db.get_connection()
        try:
            cursor = conn.cursor()
            cursor.execute("SELECT secret_encrypted FROM ipam_credentials WHERE id = %s", (cred_id,))
            stored = cursor.fetchone()[0]
        finally:
            self.db.return_connection(conn)

        self.assertIsNotNone(stored)
        self.assertNotEqual(stored, plaintext)
        self.assertNotIn(plaintext, stored)
        # And it must still decrypt back to the original.
        self.assertEqual(decrypt_token(stored), plaintext)

    def test_list_never_exposes_secret_material(self):
        self._new_credential(secret="list-should-not-show-me")
        for row in self.db.list_ipam_credentials():
            leaked = SECRET_KEYS.intersection(row.keys())
            self.assertEqual(leaked, set(), f"secret field leaked in list: {leaked}")
            self.assertIn("has_secret", row)

    def test_entry_credentials_never_expose_secret_material(self):
        cred_id, _ = self._new_credential(secret="entry-view-should-not-show-me")
        self.assertTrue(self.db.assign_credential_to_entry(self.entry_id, cred_id, "config_pull"))
        rows = self.db.get_entry_credentials(self.entry_id)
        self.assertTrue(rows)
        for row in rows:
            leaked = SECRET_KEYS.intersection(row.keys())
            self.assertEqual(leaked, set(), f"secret field leaked in entry view: {leaked}")

    def test_resolve_returns_decrypted_secret_for_internal_use(self):
        cred_id, name = self._new_credential(secret="resolve-me", extra_secret="passphrase-1")
        self.db.assign_credential_to_entry(self.entry_id, cred_id, "snmp")
        resolved = self.db.resolve_credential_secret(self.entry_id, "snmp")
        self.assertIsNotNone(resolved)
        self.assertEqual(resolved["name"], name)
        self.assertEqual(resolved["secret"], "resolve-me")
        self.assertEqual(resolved["extra_secret"], "passphrase-1")

    def test_resolve_returns_none_when_no_assignment(self):
        self.assertIsNone(self.db.resolve_credential_secret(self.entry_id, "winrm"))

    def test_credential_is_reusable_across_devices(self):
        cred_id, _ = self._new_credential(secret="shared-across-devices")
        self.db.assign_credential_to_entry(self.entry_id, cred_id, "config_pull")
        devices = self.db.get_credential_devices(cred_id)
        self.assertGreaterEqual(len(devices), 1)
        listed = {c["id"]: c for c in self.db.list_ipam_credentials()}
        self.assertGreaterEqual(listed[cred_id]["assigned_device_count"], 1)

    def test_unassign_removes_only_that_link(self):
        cred_id, _ = self._new_credential()
        self.db.assign_credential_to_entry(self.entry_id, cred_id, "config_pull")
        self.assertTrue(self.db.unassign_credential_from_entry(self.entry_id, cred_id, "config_pull"))
        remaining = [r for r in self.db.get_entry_credentials(self.entry_id)
                     if r["credential_id"] == cred_id and r["purpose"] == "config_pull"]
        self.assertEqual(remaining, [])

    def test_secret_rotation_replaces_value(self):
        cred_id, _ = self._new_credential(secret="original-secret")
        self.db.assign_credential_to_entry(self.entry_id, cred_id, "api")
        self.assertTrue(self.db.update_ipam_credential(cred_id, secret="rotated-secret"))
        resolved = self.db.resolve_credential_secret(self.entry_id, "api")
        self.assertEqual(resolved["secret"], "rotated-secret")

    def test_metadata_update_preserves_existing_secret(self):
        cred_id, _ = self._new_credential(secret="keep-me")
        self.db.assign_credential_to_entry(self.entry_id, cred_id, "api")
        # Updating non-secret fields must not wipe the stored secret.
        self.assertTrue(self.db.update_ipam_credential(cred_id, description="renamed only"))
        resolved = self.db.resolve_credential_secret(self.entry_id, "api")
        self.assertEqual(resolved["secret"], "keep-me")

    def test_managed_device_credential_resolution_uses_entry_assignment(self):
        cred_id, _ = self._new_credential(secret="entry-scoped-secret")
        self.db.assign_credential_to_entry(self.entry_id, cred_id, "config_pull")
        device_id = self.db.create_managed_device(
            name="entry-aware-device",
            host="192.0.2.88",
            platform="generic_ssh",
            transport="ssh",
            port=22,
            credential_id=None,
            ipam_entry_id=self.entry_id,
            verify_tls=False,
            pull_interval_minutes=60,
            notes="entry-scoped resolution check",
            created_by="vault-test",
        )
        self.assertIsNotNone(device_id)
        try:
            resolved = self.db.resolve_managed_device_credential({
                "credential_id": None,
                "ipam_entry_id": self.entry_id,
            })
            self.assertIsNotNone(resolved)
            self.assertEqual(resolved["secret"], "entry-scoped-secret")
        finally:
            self.db.delete_managed_device(device_id)


if __name__ == "__main__":
    unittest.main()
