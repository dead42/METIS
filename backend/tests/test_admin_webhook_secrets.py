import pathlib
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from cryptography.fernet import Fernet
from database import DatabaseHandler, encrypt_token


class WebhookSecretTests(unittest.TestCase):
    actor = {"analyst_id": 1, "analyst_name": "Synthetic Admin", "email": "admin@example.invalid"}
    def setUp(self):
        self.env = mock.patch.dict("os.environ", {"AUTH_TOKEN_KEY": Fernet.generate_key().decode()})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.db = DatabaseHandler.__new__(DatabaseHandler)
        self.conn = mock.Mock()
        self.cur = mock.Mock()
        self.conn.cursor.return_value = self.cur
        self.db.get_connection = mock.Mock(return_value=self.conn)
        self.db.return_connection = mock.Mock()

    def test_create_encrypts_and_redacts(self):
        self.cur.fetchone.return_value = {"id": 1, "secret": "stored", "failure_count": 0}
        result = self.db.create_webhook("test", "https://example.invalid", ["created"], "synthetic")
        params = self.cur.execute.call_args.args[1]
        self.assertNotIn("synthetic", params[3])
        self.assertEqual(self.db.resolve_webhook_secret(params[3]), "synthetic")
        self.assertTrue(result["has_secret"])
        self.assertNotIn("secret", result)

    def test_legacy_and_undecryptable_ciphertext(self):
        self.assertEqual(self.db.resolve_webhook_secret("legacy-synthetic"), "legacy-synthetic")
        token = encrypt_token("synthetic")
        self.assertEqual(self.db.resolve_webhook_secret(token), "synthetic")
        with self.assertRaises(ValueError):
            self.db.resolve_webhook_secret("metis-fernet:v1:bad")

    def test_edit_preserves_blank_but_null_clears(self):
        self.cur.fetchone.return_value = {"id": 1, "secret": "old"}
        self.db.update_webhook(1, name="new", secret="")
        sql, params = self.cur.execute.call_args.args
        self.assertNotIn("secret =", sql)
        self.assertEqual(params, ["new", 1])
        self.db.update_webhook(1, secret=None)
        sql, params = self.cur.execute.call_args.args
        self.assertIn("secret =", sql)
        self.assertEqual(params, [None, 1])

    def test_decryption_failure_is_not_sent_unsigned(self):
        self.cur.fetchall.return_value = [
            {"id": 1, "secret": "metis-fernet:v1:bad"},
            {"id": 2, "secret": "legacy-synthetic"},
        ]
        self.db.record_webhook_failure = mock.Mock()
        result = self.db.get_active_webhooks_for_event("created")
        self.assertEqual([r["id"] for r in result], [2])
        self.db.record_webhook_failure.assert_called_once_with(1, kind="secret_unavailable")

    def test_encryption_failure_never_writes_plaintext(self):
        with mock.patch("database.encrypt_token", side_effect=RuntimeError("unavailable")):
            result = self.db.create_webhook("test", "https://example.invalid", ["created"], "synthetic")
        self.assertIsNone(result)
        self.cur.execute.assert_not_called()
        self.conn.rollback.assert_called_once()

    def test_plaintext_encryption_fallback_is_rejected_for_all_write_paths(self):
        self.cur.fetchall.return_value = [{"id": 1, "secret": "legacy"}]
        with mock.patch("database.encrypt_token", side_effect=lambda value: value):
            self.assertIsNone(self.db.create_webhook("test", "https://example.invalid", ["created"], "synthetic"))
            with self.assertRaises(RuntimeError):
                self.db.update_webhook(1, secret="synthetic")
            with self.assertRaises(RuntimeError):
                self.db.migrate_webhook_secrets(actor=self.actor)
        statements = [call.args[0] for call in self.cur.execute.call_args_list]
        self.assertFalse(any("UPDATE webhook_subscriptions" in sql or "INSERT INTO webhook_subscriptions" in sql
                             for sql in statements))
        self.conn.commit.assert_not_called()

    def test_valid_ciphertext_for_different_secret_is_rejected(self):
        other = encrypt_token("different")
        with mock.patch("database.encrypt_token", return_value=other):
            self.assertIsNone(self.db.create_webhook("test", "https://example.invalid", ["created"], "synthetic"))
        self.cur.execute.assert_not_called()

    def test_list_errors_raise_but_empty_results_remain_empty(self):
        self.cur.fetchall.return_value = []
        self.assertEqual(self.db.get_webhooks(), [])
        self.assertEqual(self.db.get_active_webhooks_for_event("created"), [])
        self.db.get_connection.side_effect = RuntimeError("sensitive connection detail")
        with self.assertRaisesRegex(RuntimeError, "^Unable to retrieve webhooks$"):
            self.db.get_webhooks()
        with self.assertRaisesRegex(RuntimeError, "^Unable to retrieve active webhooks$"):
            self.db.get_active_webhooks_for_event("created")

    def test_explicit_migration_is_bounded_and_atomic(self):
        self.cur.fetchall.return_value = [{"id": 1, "secret": "legacy"}, {"id": 2, "secret": "next"}]
        result = self.db.migrate_webhook_secrets(actor=self.actor, limit=1)
        self.assertEqual(result, {"migrated": 1, "next_after_id": 1})
        sql, params = self.cur.execute.call_args_list[-2].args
        self.assertIn("UPDATE webhook_subscriptions", sql)
        self.assertEqual(self.db.resolve_webhook_secret(params[0]), "legacy")
        audit_sql, audit_params = self.cur.execute.call_args_list[-1].args
        self.assertIn("INSERT INTO audit_log", audit_sql)
        self.assertEqual(audit_params[:3], (1, "Synthetic Admin", "admin@example.invalid"))
        self.assertEqual(audit_params[3].adapted["migrated_ids"], [1])
        self.assertNotIn("legacy", str(audit_params[3].adapted))
        self.conn.commit.assert_called_once()
        with mock.patch("database.encrypt_token", side_effect=RuntimeError("unavailable")):
            with self.assertRaises(RuntimeError):
                self.db.migrate_webhook_secrets(actor=self.actor, limit=1)
        self.conn.rollback.assert_called_once()

    def test_migration_requires_actor_and_rolls_back_if_audit_fails(self):
        with self.assertRaises((TypeError, ValueError)):
            self.db.migrate_webhook_secrets(actor=None)
        self.db.get_connection.assert_not_called()
        self.cur.fetchall.return_value = [{"id": 1, "secret": "legacy"}]
        def execute(sql, *args):
            if "INSERT INTO audit_log" in sql:
                raise RuntimeError("audit unavailable")
        self.cur.execute.side_effect = execute
        with self.assertRaises(RuntimeError):
            self.db.migrate_webhook_secrets(actor=self.actor)
        self.conn.rollback.assert_called_once()
        self.conn.commit.assert_not_called()

    def test_update_failure_and_missing_are_distinct(self):
        self.cur.fetchone.return_value = None
        self.assertIsNone(self.db.update_webhook(1, name="new"))
        with self.assertRaises(ValueError):
            self.db.update_webhook(1, secret="")
        self.cur.execute.side_effect = RuntimeError("sensitive database failure")
        with self.assertRaisesRegex(RuntimeError, "^Unable to update webhook$"):
            self.db.update_webhook(1, name="new")
        self.conn.rollback.assert_called_once()

    def test_delete_uses_rowcount_and_propagates_errors(self):
        self.cur.rowcount = 1
        self.assertTrue(self.db.delete_webhook(1))
        self.cur.rowcount = 0
        self.assertFalse(self.db.delete_webhook(1))
        self.cur.execute.side_effect = RuntimeError("sensitive database failure")
        with self.assertRaisesRegex(RuntimeError, "^Unable to delete webhook$"):
            self.db.delete_webhook(1)
        self.conn.rollback.assert_called_once()

    def test_resume_preserves_activation_and_failure_history_and_audits(self):
        self.cur.fetchone.return_value = (1,)
        self.assertTrue(self.db.resume_webhook_delivery(1, self.actor))
        update, audit = self.cur.execute.call_args_list
        sql, params = update.args
        self.assertIn("failure_count=0", sql)
        self.assertNotIn("is_active", sql)
        self.assertNotIn("last_failure", sql)
        self.assertEqual(params, (1,))
        self.assertIn("INSERT INTO audit_log", audit.args[0])
        self.assertEqual(audit.args[1][-1].adapted, {"webhook_id": 1})
        self.conn.commit.assert_called_once()

    def test_resume_missing_and_audit_failure(self):
        self.cur.fetchone.return_value = None
        self.assertFalse(self.db.resume_webhook_delivery(1, self.actor))
        self.assertEqual(self.cur.execute.call_count, 1)
        self.conn.reset_mock()
        self.cur.reset_mock()
        self.cur.fetchone.return_value = (1,)
        def execute(sql, *args):
            if "INSERT INTO audit_log" in sql:
                raise RuntimeError("audit failure")
        self.cur.execute.side_effect = execute
        with self.assertRaisesRegex(RuntimeError, "^Unable to resume webhook delivery$"):
            self.db.resume_webhook_delivery(1, self.actor)
        self.conn.rollback.assert_called_once()
        self.conn.commit.assert_not_called()

    def test_resume_requires_valid_actor(self):
        with self.assertRaises(ValueError):
            self.db.resume_webhook_delivery(1, {"analyst_id": 1})
        self.db.get_connection.assert_not_called()
