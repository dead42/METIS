"""Strict scoped import regressions against the explicit disposable fixture."""

import csv
import io
import os
from unittest.mock import patch

import openpyxl
import psycopg2
from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient
from psycopg2 import sql

from backend.tests import test_ipam_workspace_export as fixtures
import ipam_workspace_import_routes as import_routes
from ipam_workspace_import_routes import build_ipam_workspace_import_router


class WorkspaceImportTests(fixtures.WorkspaceExportTests):
    def setUp(self):
        super().setUp()
        with self.conn.cursor() as cur:
            cur.execute("""ALTER TABLE ipam_entries ADD COLUMN entry_origin TEXT DEFAULT 'legacy';
                ALTER TABLE analyst_profiles ADD COLUMN is_admin BOOLEAN DEFAULT FALSE;
                UPDATE analyst_profiles SET is_admin = TRUE WHERE id = 10;
                CREATE SEQUENCE import_test_entry_seq START 4;
                ALTER TABLE ipam_entries ALTER COLUMN id SET DEFAULT nextval('import_test_entry_seq')""")
        self.conn.commit()
        self.user.is_admin = True

        def require_auth(request: Request):
            if request.headers.get("authorization") != "test":
                raise HTTPException(401, "Not authenticated")
            return self.user

        app = FastAPI()
        app.include_router(build_ipam_workspace_import_router(self, require_auth))
        self.import_client = TestClient(app, headers={"authorization": "test"})
        self.addCleanup(self.import_client.close)
        self.import_path = "/api/ipam/workspaces/1/import"

    def upload(self, content, *, filename="input.csv", apply=False, mode="insert_only"):
        return self.import_client.post(self.import_path, files={"file": (filename, content)},
                                       data={"apply": str(apply).lower(), "mode": mode})

    def workbook(self, entry_rows, interface_rows):
        book = openpyxl.Workbook()
        entries = book.active
        entries.title = "IPAM Entries"
        entries.append(["Network", "Network Location", "Origin Mission ID", "Entry ID"])
        for row in entry_rows:
            entries.append(row)
        sheet = book.create_sheet("Device Interfaces")
        sheet.append(["Parent Network/IP", "Network Location", "Origin Mission ID",
                      "Parent Entry ID", "Interface ID", "Interface Name"])
        for row in interface_rows:
            sheet.append(row)
        output = io.BytesIO()
        book.save(output)
        return output.getvalue()

    def test_preview_then_apply_are_scoped_and_audited(self):
        data = b"Network,Network Location,Origin Mission ID\n192.0.2.55,a,1\n"
        preview = self.upload(data)
        self.assertEqual(preview.status_code, 200)
        self.assertEqual(preview.json()["mode"], "dry_run")
        with self.conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM ipam_entries WHERE network = '192.0.2.55'")
            self.assertEqual(cur.fetchone()[0], 0)
        self.conn.rollback()
        result = self.upload(data, apply=True)
        self.assertEqual(result.status_code, 200, result.text)
        self.assertEqual(result.json()["created"], 1)
        with self.conn.cursor() as cur:
            cur.execute("SELECT origin_mission_id, entry_origin FROM ipam_entries WHERE network = '192.0.2.55'")
            self.assertEqual(cur.fetchone(), (1, "import"))
            cur.execute("SELECT action, actor_id, details->>'mission_id' FROM audit_log ORDER BY id")
            self.assertEqual(cur.fetchall(), [("workspace_ipam_import_entry", 10, "1"),
                                             ("workspace_ipam_import", 10, "1")])
        self.conn.rollback()

    def test_whole_file_rejects_foreign_ids_and_ambiguous_parent(self):
        content = self.workbook(
            [("192.0.2.55", "a", 1, None), ("198.51.100.0/24", "b", 1, 2)],
            [("198.51.100.0/24", "b", 1, 2, None, "foreign")])
        result = self.upload(content, filename="input.xlsx", apply=True)
        self.assertEqual(result.status_code, 422)
        self.assertEqual(len(result.json()["detail"]["errors"]), 2)
        with self.conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM ipam_entries WHERE network = '192.0.2.55'")
            self.assertEqual(cur.fetchone()[0], 0)
            cur.execute("SELECT COUNT(*) FROM audit_log")
            self.assertEqual(cur.fetchone()[0], 0)
        self.conn.rollback()

    def test_parent_identity_required_and_foreign_enriched_rejected(self):
        workbook = self.workbook([], [("192.0.2.0/24", "a", 1, 1, None, "new")])
        result = self.upload(workbook, filename="input.xlsx", apply=True)
        self.assertEqual(result.status_code, 200, result.text)
        self.assertEqual(result.json()["interfaces_imported"], 1)
        bad = self.workbook([], [("192.0.2.0/24", "a", 1, 1, -2, "enriched")])
        result = self.upload(bad, filename="input.xlsx", apply=True)
        self.assertEqual(result.status_code, 422)
        self.assertIn("Enriched", result.json()["detail"]["errors"][0]["message"])

    def test_actual_csv_and_xlsx_exports_skip_verified_metadata_and_interfaces(self):
        with self.conn.cursor() as cur:
            cur.execute("UPDATE analyst_profiles SET email = '+owner@example.invalid' WHERE id = 10")
            cur.execute("""UPDATE ipam_entries SET owner_analyst_id = 10, description = 'safe',
                comments = '[{"text":"=preserved","analyst":"A","timestamp":"2026-01-01"}]'::jsonb
                WHERE id = 1""")
        self.conn.commit()
        for fmt in ("csv", "xlsx"):
            with self.subTest(format=fmt):
                exported = self.export_client.get(self.path + "?format=" + fmt)
                self.assertEqual(exported.status_code, 200)
                if fmt == "csv":
                    row = next(csv.DictReader(io.StringIO(exported.text)))
                else:
                    book = openpyxl.load_workbook(io.BytesIO(exported.content), read_only=True)
                    rows = book["IPAM Entries"].iter_rows(values_only=True)
                    row = dict(zip(next(rows), next(rows)))
                    book.close()
                self.assertTrue(row["Comments"].startswith("'=preserved"))
                self.assertEqual(row["Owner Analyst Email"], "'+owner@example.invalid")
                preview = self.upload(exported.content, filename="export." + fmt)
                self.assertEqual(preview.status_code, 200, preview.text)
                self.assertEqual(preview.json()["errors"], [])
                result = self.upload(exported.content, filename="export." + fmt, apply=True)
                self.assertEqual(result.status_code, 200, result.text)
                self.assertEqual(result.json()["created"], 0)
                self.assertEqual(result.json()["interfaces_imported"], 0)
                self.assertEqual(result.json()["skipped"], 3 if fmt == "xlsx" else 1)
        with self.conn.cursor() as cur:
            cur.execute("SELECT owner_analyst_id, comments FROM ipam_entries WHERE id = 1")
            owner, comments = cur.fetchone()
            self.assertEqual(owner, 10)
            self.assertEqual(comments[0]["text"], "=preserved")
            cur.execute("SELECT COUNT(*) FROM ipam_device_interfaces_enriched WHERE ipam_entry_id = 1")
            self.assertEqual(cur.fetchone()[0], 2)
        self.conn.rollback()

    def test_new_or_foreign_rows_with_metadata_fail_atomically(self):
        header = "Network,Network Location,Origin Mission ID,Entry ID,Comments,Owner Analyst Email\n"
        for existing in ("192.0.2.99,a,1,,new,owner@example.invalid",
                         "192.0.2.99,a,1,,'=comment,",
                         "192.0.2.99,a,1,,,'+owner@example.invalid",
                         "198.51.100.0/24,b,1,2,foreign,owner@example.invalid"):
            with self.subTest(row=existing):
                payload = (header + "192.0.2.55,a,1,,,\n" + existing + "\n").encode()
                response = self.upload(payload, apply=True)
                self.assertEqual(response.status_code, 422, response.text)
        with self.conn.cursor() as cur:
            cur.execute("SELECT count(*) FROM ipam_entries WHERE network = '192.0.2.55'")
            self.assertEqual(cur.fetchone()[0], 0)
            cur.execute("SELECT count(*) FROM audit_log")
            self.assertEqual(cur.fetchone()[0], 0)
        self.conn.rollback()

    def test_enriched_id_must_match_values_and_cannot_be_omitted(self):
        with self.conn.cursor() as cur:
            cur.execute("UPDATE ipam_entries SET description = 'safe' WHERE id = 1")
        self.conn.commit()
        exported = self.export_client.get(self.path + "?format=xlsx")
        book = openpyxl.load_workbook(io.BytesIO(exported.content))
        sheet = book["Device Interfaces"]
        headers = [cell.value for cell in sheet[1]]
        for row in sheet.iter_rows(min_row=2):
            if row[headers.index("Interface ID")].value == -1:
                row[headers.index("Description")].value = "changed"
        output = io.BytesIO()
        book.save(output)
        response = self.upload(output.getvalue(), filename="changed.xlsx", apply=True)
        self.assertEqual(response.status_code, 422)
        self.assertIn("read-only", response.json()["detail"]["errors"][0]["message"])
        missing = self.workbook([], [("192.0.2.0/24", "a", 1, 1, None, "enriched")])
        response = self.upload(missing, filename="missing.xlsx", apply=True)
        self.assertEqual(response.status_code, 422)
        self.assertIn("signed", response.json()["detail"]["errors"][0]["message"])
        with self.conn.cursor() as cur:
            cur.execute("SELECT description FROM ipam_device_interfaces_enriched WHERE id = 1")
            self.assertIsNone(cur.fetchone()[0])
            cur.execute("SELECT count(*) FROM audit_log")
            self.assertEqual(cur.fetchone()[0], 0)
        self.conn.rollback()

    def test_audit_failure_rolls_back_whole_batch(self):
        with self.conn.cursor() as cur:
            cur.execute("""ALTER TABLE audit_log ADD CONSTRAINT reject_import
                CHECK (action <> 'workspace_ipam_import') NOT VALID""")
        self.conn.commit()
        content = self.workbook([("192.0.2.55", "a", 1, None)],
                                [("192.0.2.0/24", "a", 1, 1, None, "rollback")])
        result = self.upload(content, filename="input.xlsx", apply=True)
        self.assertEqual(result.status_code, 500)
        with self.conn.cursor() as cur:
            cur.execute("SELECT count(*) FROM ipam_entries WHERE network = '192.0.2.55'")
            self.assertEqual(cur.fetchone()[0], 0)
            cur.execute("SELECT count(*) FROM ipam_device_interfaces WHERE interface_name = 'rollback'")
            self.assertEqual(cur.fetchone()[0], 0)
            cur.execute("SELECT count(*) FROM audit_log")
            self.assertEqual(cur.fetchone()[0], 0)
        self.conn.rollback()

    def test_explicit_origin_admin_and_modes_fail_closed(self):
        data = b"Network,Network Location,Origin Mission ID,Entry ID\n192.0.2.55,a,,123\n"
        self.assertEqual(self.upload(data, apply=True).status_code, 422)
        self.assertEqual(self.upload(data, apply=True, mode="upsert").status_code, 422)
        self.user.is_admin = False
        self.assertEqual(self.upload(data).status_code, 403)

    def test_stale_admin_session_rejected_for_preview_and_apply(self):
        data = b"Network,Network Location,Origin Mission ID\n192.0.2.55,a,1\n"
        for active, admin in ((False, True), (True, False)):
            with self.subTest(active=active, admin=admin):
                with self.conn.cursor() as cur:
                    cur.execute("UPDATE analyst_profiles SET is_active = %s, is_admin = %s WHERE id = 10",
                                (active, admin))
                self.conn.commit()
                for apply in (False, True):
                    response = self.upload(data, apply=apply)
                    self.assertEqual(response.status_code, 403, response.text)
        self.user.analyst_id = 999
        for apply in (False, True):
            self.assertEqual(self.upload(data, apply=apply).status_code, 403)
        with self.conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM ipam_entries WHERE network = '192.0.2.55'")
            self.assertEqual(cur.fetchone()[0], 0)
            cur.execute("SELECT COUNT(*) FROM audit_log")
            self.assertEqual(cur.fetchone()[0], 0)
        self.conn.rollback()

    def test_current_admin_lock_blocks_revocation_until_preview_or_apply_ends(self):
        other = psycopg2.connect(
            host=os.environ["DATABASE_HOST"], port=os.environ["DATABASE_PORT"],
            dbname=os.environ["DATABASE_NAME"], user=os.environ["DATABASE_USER"],
            password=os.environ["DATABASE_PASSWORD"], connect_timeout=3,
        )
        self.addCleanup(other.close)
        original = import_routes.set_identity_history_actor
        attempts = []

        def verify_lock(cur, actor):
            original(cur, actor)
            for column in ("is_active", "is_admin"):
                with other.cursor() as check:
                    check.execute(sql.SQL("SET LOCAL search_path TO {}").format(sql.Identifier(self.schema)))
                    check.execute("SET LOCAL lock_timeout = '200ms'")
                    with self.assertRaises(psycopg2.errors.LockNotAvailable):
                        check.execute(sql.SQL("UPDATE analyst_profiles SET {} = FALSE WHERE id = 10")
                                      .format(sql.Identifier(column)))
                other.rollback()
                attempts.append(column)

        data = b"Network,Network Location,Origin Mission ID\n192.0.2.55,a,1\n"
        with patch.object(import_routes, "set_identity_history_actor", side_effect=verify_lock):
            for apply in (False, True):
                response = self.upload(data, apply=apply)
                self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(attempts, ["is_active", "is_admin", "is_active", "is_admin"])
        with other.cursor() as cur:
            cur.execute(sql.SQL("SET LOCAL search_path TO {}").format(sql.Identifier(self.schema)))
            cur.execute("SET LOCAL lock_timeout = '200ms'")
            cur.execute("UPDATE analyst_profiles SET is_admin = FALSE WHERE id = 10")
        other.rollback()

    def test_bad_headers_and_escaped_formula_text_fail_closed(self):
        self.assertEqual(self.upload(b"Network,Other\n192.0.2.55,x\n", apply=True).status_code, 422)
        data = (b"Network,Network Location,Origin Mission ID,Description\n"
                b"192.0.2.55,a,1,'=untrusted\n")
        self.assertEqual(self.upload(data, apply=True).status_code, 422)

    def test_raw_formulas_in_existing_read_only_metadata_are_rejected(self):
        headers = ["Network", "Network Location", "Origin Mission ID", "Entry ID",
                   "Comments", "Owner Analyst Email"]
        for fmt in ("csv", "xlsx"):
            for field in ("Comments", "Owner Analyst Email"):
                with self.subTest(format=fmt, field=field):
                    row = ["192.0.2.0/24", "a", 1, 1, "", ""]
                    row[headers.index(field)] = "=1+1"
                    if fmt == "csv":
                        output = io.StringIO(newline="")
                        writer = csv.writer(output)
                        writer.writerow(headers)
                        writer.writerow(row)
                        content = output.getvalue().encode()
                    else:
                        book = openpyxl.Workbook()
                        sheet = book.active
                        sheet.title = "IPAM Entries"
                        sheet.append(headers)
                        sheet.append(row)
                        output = io.BytesIO()
                        book.save(output)
                        content = output.getvalue()
                    response = self.upload(content, filename="input." + fmt, apply=True)
                    self.assertEqual(response.status_code, 422, response.text)
                    self.assertIn("formula", response.json()["detail"])
