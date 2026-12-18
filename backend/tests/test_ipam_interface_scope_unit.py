"""Database-free checks for interface origin authorization."""
import sys
import unittest
from pathlib import Path
from fastapi import HTTPException

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from database import DatabaseHandler


class Cursor:
    def __init__(self, global_parent=True, reparented=False):
        self.global_parent = global_parent
        self.reparented = reparented
        self.commands = []
        self.rowcount = 1
        self.one = None
        self.many = []

    def execute(self, query, params=()):
        self.commands.append((query, params))
        if query.startswith("SELECT parent_entry_id FROM") or query.startswith("SELECT ipam_entry_id FROM"):
            self.one = (7,)
        elif "SELECT NULLIF(to_jsonb(ipam_entries)" in query:
            self.one = (None if self.global_parent else 1,)
        elif "SELECT id FROM ipam_entries" in query:
            self.one = (7,)
        elif query.startswith("SELECT 1 FROM ipam_device_interfaces"):
            self.one = None if self.reparented else (1,)
        else:
            self.one = (11,)

    def fetchone(self):
        return self.one

    def fetchall(self):
        return self.many


class Connection:
    def __init__(self, cursor):
        self.value = cursor
        self.commits = 0
        self.rollbacks = 0

    def cursor(self, **kwargs):
        return self.value

    def commit(self):
        self.commits += 1

    def rollback(self):
        self.rollbacks += 1


class InterfaceScopeUnitTests(unittest.TestCase):
    def handler(self, global_parent=True, reparented=False):
        cursor = Cursor(global_parent, reparented)
        conn = Connection(cursor)
        db = DatabaseHandler.__new__(DatabaseHandler)
        db.get_connection = lambda: conn
        db.return_connection = lambda conn: None
        return db, conn, cursor

    def test_scoped_parent_blocks_both_interface_id_signs(self):
        for iface in (4, -4):
            for operation in ("update", "delete"):
                with self.subTest(iface=iface, operation=operation):
                    db, conn, cursor = self.handler(global_parent=False)
                    with self.assertRaises(HTTPException):
                        (db.update_device_interface(iface, description="blocked")
                         if operation == "update" else db.delete_device_interface(iface))
                    self.assertFalse(any(q.lstrip().startswith(("UPDATE", "DELETE")) for q, _ in cursor.commands))
                    self.assertEqual(conn.rollbacks, 1)

    def test_reparented_interface_is_not_mutated(self):
        db, conn, cursor = self.handler(reparented=True)
        self.assertFalse(db.update_device_interface(4, description="blocked"))
        self.assertFalse(any(q.lstrip().startswith("UPDATE") for q, _ in cursor.commands))
        self.assertEqual(conn.rollbacks, 1)

    def test_enriched_update_excludes_unsupported_field_and_its_value(self):
        db, conn, cursor = self.handler()
        self.assertTrue(db.update_device_interface(-4, sub_interface="ignored", description="safe"))
        query, values = cursor.commands[-1]
        self.assertIn("UPDATE ipam_device_interfaces_enriched", query)
        self.assertEqual(values, ["safe", 4])
        self.assertEqual(conn.commits, 1)

    def test_enriched_unsupported_only_returns_422_without_write(self):
        db, conn, cursor = self.handler()
        with self.assertRaises(HTTPException) as exc:
            db.update_device_interface(-4, sub_interface="unsupported")
        self.assertEqual(exc.exception.status_code, 422)
        self.assertIn("sub_interface", exc.exception.detail)
        self.assertEqual(conn.rollbacks, 1)
        self.assertEqual(conn.commits, 0)
        self.assertFalse(any(q.lstrip().startswith(("UPDATE", "INSERT")) for q, _ in cursor.commands))

    def test_create_rejects_scoped_parent_before_insert(self):
        db, conn, cursor = self.handler(global_parent=False)
        with self.assertRaises(HTTPException):
            db.create_device_interface(7, "blocked")
        self.assertFalse(any(q.lstrip().startswith("INSERT") for q, _ in cursor.commands))
        self.assertEqual(conn.rollbacks, 1)

    def test_reads_include_origin_unless_global_only_is_requested(self):
        db, _, cursor = self.handler()
        db.get_device_interfaces(7)
        self.assertIn("AS origin_mission_id", cursor.commands[0][0])
        db.get_all_device_interfaces()
        self.assertIn("AS origin_mission_id", cursor.commands[1][0])
        self.assertNotIn("to_jsonb(ie)->>'origin_mission_id' IS NULL", cursor.commands[1][0])
        db.get_all_device_interfaces(global_only=True)
        self.assertEqual(cursor.commands[2][0].count("to_jsonb(ie)->>'origin_mission_id' IS NULL"), 2)

    def test_failed_write_rolls_back_and_propagates(self):
        db, conn, cursor = self.handler()
        execute = cursor.execute

        def fail_update(query, params=()):
            if query.startswith("UPDATE ipam_device_interfaces "):
                raise RuntimeError("synthetic write failure")
            return execute(query, params)

        cursor.execute = fail_update
        with self.assertRaisesRegex(RuntimeError, "synthetic write failure"):
            db.update_device_interface(4, description="unsafe")
        self.assertEqual(conn.commits, 0)
        self.assertEqual(conn.rollbacks, 1)


if __name__ == "__main__":
    unittest.main()
